"""Pack Manager state: install / rollback / remove with staging, a smoke test,
atomic activation and an audit log (Update Pack spec sections 7, 8, 14, 15).

Layout under ``$SKOS_HOME`` (default ``~/.local/share/skos``), all 0700/0600:

    packs/<classification>/<pack_id>-<version>.zip   every archive installed
    versions/<pack_id>/<version>/                    verified, extracted files
    active/<pack_id> -> ../versions/<pack_id>/<version>   (symlink, swapped atomically)
    installed.json                                   state (see PackState)
    audit.jsonl                                      one JSON object per action

Nothing is changed unless every step succeeds: a failure before activation
leaves the previous version active and untouched.
"""

from __future__ import annotations

import fcntl
import getpass
import json
import os
import re
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app import __version__ as ENGINE_VERSION
from app.config import Settings
from app.ingestion.snapshot import snapshot_tree
from app.models.assessment import AssessmentInput
from app.models.pack import PackClassification, PackTrust
from app.models.report import ReportStatus
from app.models.risk import RiskRule
from app.packs.archive import MAX_ENTRY_BYTES, read_pack_zip, read_zip_bytes
from app.packs.diff import PackDiff, diff_report_groups, diff_rules
from app.packs.manifest import PACK_ID_PATTERN, _PackId, allowed_pack_path
from app.packs.signing import TrustedKey
from app.packs.trusted_keys import TRUSTED_KEYS
from app.packs.verify import PackVerifyError, Problem, VerifiedPack, parse_manifest, verify_pack
from app.reviewer.rule_loader import RuleCatalogue
from app.safe_errors import format_validation_error


class PackStoreError(Exception):
    """A pack operation failed; the installed state is unchanged."""


class InstalledPack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    manifest_sha256: str
    classification: PackClassification
    trust: PackTrust
    installed_at: datetime
    history: list[str] = Field(default_factory=list)  # versions previously active


class StoreState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Keys are pack ids: a corrupted installed.json must not name a path outside
    # active/ or versions/ (Antigravity ADV-04).
    packs: dict[_PackId, InstalledPack] = Field(default_factory=dict)
    # Manifest sha256s the operator approved although unsigned. An installed
    # pack is re-verified on every load; an unsigned one loads only if its
    # manifest is still one of these.
    approved_manifests: list[str] = Field(default_factory=list)


def skos_home() -> Path:
    override = os.environ.get("SKOS_HOME")
    if override:
        return Path(override)
    return Path.home() / ".local" / "share" / "skos"


def _mkdir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def _atomic_write(path: Path, data: bytes) -> None:
    _mkdir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def load_state(home: Path | None = None) -> StoreState:
    path = (home or skos_home()) / "installed.json"
    if not path.exists():
        return StoreState()
    try:
        raw = path.read_bytes()
        if len(raw) > 1_000_000:
            raise PackStoreError("installed.json is too large")
        return StoreState.model_validate_json(raw)
    except ValidationError as exc:
        raise PackStoreError(f"installed.json: {format_validation_error(exc)}") from None
    except OSError as exc:
        raise PackStoreError(f"installed.json unreadable ({type(exc).__name__})") from None


def _save_state(home: Path, state: StoreState) -> None:
    _atomic_write(home / "installed.json", state.model_dump_json(indent=2).encode("utf-8"))


def audit(home: Path, action: str, **fields: Any) -> None:
    """Append one audit record. Never contains file content or secrets - only
    ids, versions, hashes and outcomes."""
    record = {
        "timestamp": datetime.now(UTC).isoformat(),
        "operator": getpass.getuser(),
        "action": action,
        **fields,
    }
    _mkdir(home)
    path = home / "audit.jsonl"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


class AuditIncompleteError(PackStoreError):
    """The change IS committed and active; only its final audit record failed."""


def _final_audit(home: Path, action: str, done: str, **fields: Any) -> None:
    """The last step of a committed change. If it fails the change stands
    (the "committing" record already names it); say so plainly instead of
    reporting the change as failed (Codex re-review F05)."""
    try:
        audit(home, action, **fields)
    except OSError as exc:
        raise AuditIncompleteError(
            f"{done} successfully, but the final audit record could not be written "
            f"({type(exc).__name__}); the preceding 'committing' record identifies the change"
        ) from None


@contextmanager
def _locked(home: Path) -> Iterator[None]:
    _mkdir(home)
    fd = os.open(home / ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PackStoreError("another pack operation is in progress") from None
        yield
    finally:
        os.close(fd)


def read_pack_dir(directory: Path) -> dict[str, bytes]:
    """Read an extracted pack directory through a no-follow snapshot (a
    symlink anywhere is refused), with the same allowlist and size caps as
    a ZIP."""
    snap = snapshot_tree(directory)
    try:
        files: dict[str, bytes] = {}
        for dirpath, _, filenames in os.walk(snap):
            for name in filenames:
                full = Path(dirpath) / name
                rel = full.relative_to(snap).as_posix()
                if not allowed_pack_path(rel):
                    raise PackVerifyError(Problem.INVALID, f"unexpected file {rel!r} in pack")
                with full.open("rb") as fh:
                    data = fh.read(MAX_ENTRY_BYTES + 1)
                if len(data) > MAX_ENTRY_BYTES:
                    raise PackVerifyError(Problem.INVALID, f"{rel}: too large")
                files[rel] = data
        return files
    finally:
        shutil.rmtree(snap, ignore_errors=True)


def _check_pack_id(pack_id: str) -> str:
    """Every operation that builds a path from a pack id validates it first, so
    ``../x`` or an absolute path can never reach active/ or versions/
    (Antigravity ADV-04: `skos pack remove ../../link` unlinked any symlink)."""
    if not isinstance(pack_id, str) or not re.fullmatch(PACK_ID_PATTERN, pack_id):
        raise PackStoreError(f"invalid pack id: must match {PACK_ID_PATTERN}")
    return pack_id


def _active_target(home: Path, pack_id: str) -> Path | None:
    _check_pack_id(pack_id)
    link = home / "active" / pack_id
    if not link.is_symlink():
        return None
    try:
        target = (link.parent / os.readlink(link)).resolve()
        versions = (home / "versions" / pack_id).resolve()
    # a symlink loop raises RuntimeError (Antigravity ADV-06)
    except (RuntimeError, OSError) as exc:
        raise PackStoreError(
            f"active/{pack_id} cannot be resolved ({type(exc).__name__})"
        ) from None
    if target.parent != versions:
        raise PackStoreError(f"active/{pack_id} points outside versions/{pack_id}")
    return target


def _activate(home: Path, pack_id: str, version: str) -> None:
    _check_pack_id(pack_id)
    active = _mkdir(home / "active")
    tmp = active / f".{pack_id}-{secrets.token_hex(4)}"
    os.symlink(Path("..") / "versions" / pack_id / version, tmp)
    os.replace(tmp, active / pack_id)  # atomic


def _switch(
    home: Path, old: StoreState, new: StoreState, pack_id: str, version: str | None
) -> None:
    """Record the new state, then move the active link (``None`` = remove it).

    Registry first: if the process dies between the two steps, the registry
    and the link disagree and verify_active() refuses the pack (fail closed,
    recoverable with rollback/remove) instead of silently running an
    unrecorded version. If the link step itself fails, the old registry is
    restored before the error propagates (Codex review F05)."""
    _check_pack_id(pack_id)
    _save_state(home, new)
    try:
        if version is None:
            (home / "active" / pack_id).unlink(missing_ok=True)
        else:
            _activate(home, pack_id, version)
    except BaseException:
        _save_state(home, old)
        raise


@dataclass
class ActivePack:
    pack_id: str
    verified: VerifiedPack | None
    problem: PackVerifyError | None = None


def _verify_installed(
    home: Path,
    pack_id: str,
    record: InstalledPack,
    *,
    trusted: dict[str, TrustedKey] | None,
    today: date | None,
    require_license: bool = True,
) -> VerifiedPack:
    """Verify the active files of ``pack_id`` AS the installation ``record``
    describes. Used for loading and - with the license check off - for the
    baseline that install/rollback diff against: a tampered baseline must
    never decide whether a change needs approval (Codex re-review F25)."""
    target = _active_target(home, pack_id)
    if target is None:
        raise PackVerifyError(
            Problem.INVALID,
            "installed but not active (run `skos pack rollback ... --approve-sensitive`)",
        )
    files = read_pack_dir(target)
    # Identity first, before any check that could end in a skippable outcome
    # (an expired license must not mask a replayed version - F02).
    m, sha = parse_manifest(files)
    if (
        m.pack_id != pack_id
        or m.version != record.version
        or target.name != record.version
        or sha != record.manifest_sha256
        or m.classification is not record.classification
    ):
        raise PackVerifyError(
            Problem.INVALID,
            "active files do not match the recorded installation "
            f"({record.version}, manifest {record.manifest_sha256[:12]}...)",
        )
    # Operator approval exists only for installs the operator approved; a
    # signed install must keep verifying as signed (F17).
    operator_approved = record.trust is PackTrust.OPERATOR_APPROVED
    verified = verify_pack(
        files,
        trusted=TRUSTED_KEYS if trusted is None else trusted,
        engine_version=ENGINE_VERSION,
        today=today or date.today(),
        approved=frozenset({record.manifest_sha256}) if operator_approved else frozenset(),
        require_license=require_license,
    )
    if verified.trust is not record.trust:
        raise PackVerifyError(
            Problem.INVALID,
            f"trust changed from {record.trust.value} to {verified.trust.value}",
        )
    return verified


@dataclass
class Baseline:
    """What install/rollback diff against. ``problem`` is set when something
    is active but cannot be verified as the recorded installation: the diff
    then runs against nothing and the change is a recovery that always needs
    --approve-sensitive (Codex re-review F25/F30)."""

    rules: list[RiskRule]
    problem: str | None = None
    report_groups: dict[str, list[str]] = field(default_factory=dict)


def _baseline(
    home: Path,
    pack_id: str,
    record: InstalledPack | None,
    *,
    trusted: dict[str, TrustedKey] | None,
    today: date | None,
) -> Baseline:
    """The rules of what is active now, verified strictly, for diffing."""
    if record is None:
        # A lost or emptied installed.json must not turn an update into a
        # first install with no baseline (F25).
        if (home / "active" / pack_id).is_symlink():
            return Baseline(
                [], f"{pack_id} is active but missing from installed.json; it cannot "
                "serve as the baseline for approving changes"
            )
        return Baseline([])
    try:
        installed = _verify_installed(
            home, pack_id, record, trusted=trusted, today=today, require_license=False
        )
        return Baseline(
            installed.catalogue.rules,
            report_groups={g: list(ids) for g, ids in installed.manifest.report_groups.items()},
        )
    except (PackVerifyError, PackStoreError, OSError) as exc:
        return Baseline(
            [], f"the installed {pack_id} {record.version} failed verification ({exc}); it "
            "cannot serve as the baseline for approving changes"
        )


def verify_active(
    home: Path | None = None,
    *,
    trusted: dict[str, TrustedKey] | None = None,
    today: date | None = None,
) -> list[ActivePack]:
    """Re-verify every active pack from its extracted files.

    The files must be exactly the installation the registry records: same
    pack id, version (also the directory name) and manifest sha256. Operator
    approval counts only for that recorded manifest, so an older approved
    version swapped into place is detected (Codex review F02). An active
    link without a registry entry - e.g. a lost or emptied installed.json -
    is an error, never a silent "nothing installed" (F06).
    """
    home = home or skos_home()
    state = load_state(home)
    active_dir = home / "active"
    linked = (
        {p.name for p in active_dir.iterdir() if not p.name.startswith(".")}
        if active_dir.is_dir()
        else set()
    )
    out: list[ActivePack] = []
    for pack_id in sorted(set(state.packs) | linked):
        record = state.packs.get(pack_id)
        try:
            if record is None:
                raise PackVerifyError(
                    Problem.INVALID,
                    "active but missing from installed.json (state lost?) - reinstall it "
                    "with --approve-sensitive or `skos pack remove` it",
                )
            verified = _verify_installed(home, pack_id, record, trusted=trusted, today=today)
            out.append(ActivePack(pack_id, verified))
        except PackVerifyError as exc:
            out.append(ActivePack(pack_id, None, exc))
        except (OSError, PackStoreError) as exc:
            out.append(
                ActivePack(
                    pack_id, None, PackVerifyError(Problem.INVALID, f"unreadable: {exc}")
                )
            )
    return out


def _smoke_test(core: RuleCatalogue, packs: list[VerifiedPack]) -> None:
    from app.packs.loader import apply_verified  # local: loader imports store
    from app.reviewer.report import build_report

    catalogue = apply_verified(core, packs)
    # Settings.from_env() resolves the safe-test root like every other entry
    # point (a checkout's safe_tests/, else the copy bundled in the wheel);
    # a bare Settings() is relative to the cwd and broke installs run from
    # anywhere but a source checkout.
    report = build_report(
        AssessmentInput(name="skos-pack-smoke-test"),
        catalogue,
        settings=Settings.from_env(),
    )
    if report.status is not ReportStatus.COMPLETED:
        raise PackStoreError("smoke test failed: an empty assessment did not complete")


def _diff_against(baseline: Baseline, target: VerifiedPack) -> PackDiff:
    """Rules AND report groups (Antigravity ADV-05) of what is active vs the target."""
    diff = diff_rules(baseline.rules, target.catalogue.rules)
    new_groups = {g: list(ids) for g, ids in target.manifest.report_groups.items()}
    return diff_report_groups(diff, baseline.report_groups, new_groups)


def _needs_approval(diff: PackDiff, target: VerifiedPack, baseline: Baseline) -> list[str]:
    """The one approval policy for install AND rollback (Codex review F07)."""
    needs = list(diff.sensitive)
    if baseline.problem is not None:
        needs.insert(0, f"recovery: {baseline.problem}")
    if target.manifest.classification is PackClassification.CONFIDENTIAL:
        needs.append("confidential pack (customer-specific)")
    return needs


@dataclass
class ChangePlan:
    verified: VerifiedPack
    files: dict[str, bytes]
    archive: bytes
    previous: InstalledPack | None
    diff: PackDiff
    needs_approval: list[str]


def plan_install(
    zip_path: Path,
    *,
    home: Path | None = None,
    allow_unsigned: bool = False,
    trusted: dict[str, TrustedKey] | None = None,
    today: date | None = None,
    archive: bytes | None = None,
) -> ChangePlan:
    """Steps 1-10: read, verify, and diff against what is active. Changes nothing.
    ``archive``: the ZIP bytes already read by the caller, so what is shown and
    what is installed are the same bytes (Antigravity ADV-05)."""
    home = home or skos_home()
    if archive is None:
        archive = read_zip_bytes(zip_path)
    files = read_pack_zip(archive)
    verified = verify_pack(
        files,
        trusted=TRUSTED_KEYS if trusted is None else trusted,
        engine_version=ENGINE_VERSION,
        today=today or date.today(),
        allow_unsigned=allow_unsigned,
    )
    state = load_state(home)
    previous = state.packs.get(verified.manifest.pack_id)
    baseline = _baseline(
        home, verified.manifest.pack_id, previous, trusted=trusted, today=today
    )
    diff = _diff_against(baseline, verified)
    needs = _needs_approval(diff, verified, baseline)
    return ChangePlan(verified, files, archive, previous, diff, needs)


def install(
    zip_path: Path,
    core: RuleCatalogue,
    *,
    home: Path | None = None,
    allow_unsigned: bool = False,
    approve_sensitive: bool = False,
    trusted: dict[str, TrustedKey] | None = None,
    today: date | None = None,
    archive: bytes | None = None,
    expect_manifest_sha256: str | None = None,
    expect_previous_sha256: str | None = None,
) -> ChangePlan:
    """``archive`` / ``expect_manifest_sha256``: install exactly the bytes (and
    the manifest) the operator was shown. ``expect_previous_sha256``: the
    manifest sha256 of the version that was active when the diff was shown
    ("" = none was installed); if another process changed it since, the diff
    the operator approved is not the one that would apply, so nothing is
    installed (Codex review of ADV-05)."""
    home = home or skos_home()
    with _locked(home):
        try:
            plan = plan_install(
                zip_path, home=home, allow_unsigned=allow_unsigned, trusted=trusted, today=today,
                archive=archive,
            )
        except (PackVerifyError, ValueError) as exc:
            audit(home, "install", source=zip_path.name, verification_result=str(exc),
                  install_result="rejected")
            raise
        m = plan.verified.manifest
        if (
            expect_manifest_sha256 is not None
            and plan.verified.manifest_sha256 != expect_manifest_sha256
        ):
            audit(home, "install", source=zip_path.name, install_result="rejected-changed",
                  verification_result="the pack changed after it was reviewed")
            raise PackStoreError("the pack changed after it was reviewed; nothing was installed")
        if expect_previous_sha256 is not None:
            now_previous = plan.previous.manifest_sha256 if plan.previous else ""
            if now_previous != expect_previous_sha256:
                audit(home, "install", source=zip_path.name,
                      install_result="rejected-baseline-changed",
                      verification_result="the active version changed after the diff was shown")
                raise PackStoreError(
                    "the active version changed after the diff was shown; review again"
                )
        audit_base = {
            "pack_id": m.pack_id,
            "old_version": plan.previous.version if plan.previous else None,
            "new_version": m.version,
            "manifest_hash": plan.verified.manifest_sha256,
            "verification_result": "ok",
        }
        if plan.needs_approval and not approve_sensitive:
            audit(home, "install", install_result="needs-approval", **audit_base)
            raise PackStoreError(
                "sensitive change(s) need --approve-sensitive: " + "; ".join(plan.needs_approval)
            )
        state = load_state(home)
        versions = _mkdir(home / "versions" / m.pack_id)
        final = versions / m.version
        reuse = False
        if final.exists():
            try:
                existing_files = read_pack_dir(final)
                existing_sha = parse_manifest(existing_files)[1]
            except (PackVerifyError, OSError):
                existing_sha = None
                existing_files = {}
            if existing_sha is not None and existing_sha != plan.verified.manifest_sha256:
                audit(home, "install", install_result="rejected-version-reuse", **audit_base)
                raise PackStoreError(
                    f"version {m.version} is already installed with different content; "
                    "a released version must never change"
                )
            # Reuse the kept copy only if it is byte-identical to what was just
            # verified; otherwise it is repaired from the verified staging
            # copy below (Codex re-review F24).
            reuse = existing_files == plan.files
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=versions))
        try:
            for rel, data in plan.files.items():
                dest = staging / rel
                _mkdir(dest.parent)
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
            # validator: re-verify what actually landed on disk
            restaged = verify_pack(
                read_pack_dir(staging),
                trusted=TRUSTED_KEYS if trusted is None else trusted,
                engine_version=ENGINE_VERSION,
                today=today or date.today(),
                allow_unsigned=allow_unsigned,
            )
            others = [
                a.verified for a in verify_active(home, trusted=trusted, today=today)
                if a.verified is not None and a.pack_id != m.pack_id
            ]
            _smoke_test(core, [*others, restaged])
            if not reuse:
                # Keep the old copy until the verified one is in place, and
                # put it back if publishing fails (Codex re-review F26).
                aside = None
                if final.exists():
                    aside = versions / f".replaced-{m.version}-{secrets.token_hex(4)}"
                    os.rename(final, aside)
                try:
                    os.rename(staging, final)
                except BaseException:
                    if aside is not None:
                        os.rename(aside, final)
                    raise
                if aside is not None:
                    shutil.rmtree(aside, ignore_errors=True)
        except BaseException as exc:
            shutil.rmtree(staging, ignore_errors=True)
            audit(home, "install", install_result=f"failed: {type(exc).__name__}", **audit_base)
            raise
        shutil.rmtree(staging, ignore_errors=True)

        kept = _mkdir(home / "packs" / m.classification.value)
        archive_path = kept / f"{m.pack_id}-{m.version}.zip"
        if not archive_path.exists():
            _atomic_write(archive_path, plan.archive)

        old_state = state.model_copy(deep=True)
        history = list(plan.previous.history) if plan.previous else []
        if plan.previous and plan.previous.version != m.version:
            history.append(plan.previous.version)
        state.packs[m.pack_id] = InstalledPack(
            version=m.version,
            manifest_sha256=plan.verified.manifest_sha256,
            classification=m.classification,
            trust=plan.verified.trust,
            installed_at=datetime.now(UTC),
            history=history,
        )
        if (
            plan.verified.trust is PackTrust.OPERATOR_APPROVED
            and plan.verified.manifest_sha256 not in state.approved_manifests
        ):
            state.approved_manifests.append(plan.verified.manifest_sha256)
        audit(home, "install", install_result="committing", **audit_base)
        _switch(home, old_state, state, m.pack_id, m.version)
        _final_audit(home, "install", "installed and activated", install_result="ok",
                     **audit_base)
        return plan


def rollback(
    pack_id: str,
    version: str,
    core: RuleCatalogue,
    *,
    home: Path | None = None,
    approve_sensitive: bool = False,
    trusted: dict[str, TrustedKey] | None = None,
    today: date | None = None,
) -> PackDiff:
    _check_pack_id(pack_id)
    home = home or skos_home()
    trusted_keys = TRUSTED_KEYS if trusted is None else trusted
    with _locked(home):
        state = load_state(home)
        current = state.packs.get(pack_id)
        if current is None:
            raise PackStoreError(f"pack {pack_id!r} is not installed")
        if not re.fullmatch(r"\d{4}\.\d{2}\.\d{1,4}", version):
            raise PackStoreError("version must look like YYYY.MM.PATCH")
        target = home / "versions" / pack_id / version
        if not target.is_dir():
            raise PackStoreError(f"version {version!r} of {pack_id!r} is not available")
        base = {"pack_id": pack_id, "old_version": current.version, "new_version": version}
        try:
            verified = verify_pack(
                read_pack_dir(target), trusted=trusted_keys, engine_version=ENGINE_VERSION,
                today=today or date.today(), approved=frozenset(state.approved_manifests),
            )
            # The kept files must be the release that was asked for, not
            # another validly signed one renamed into its place (F29).
            if verified.manifest.pack_id != pack_id or verified.manifest.version != version:
                raise PackStoreError(
                    f"versions/{pack_id}/{version} holds a different release; reinstall it "
                    "from its ZIP"
                )
            baseline = _baseline(home, pack_id, current, trusted=trusted, today=today)
            diff = _diff_against(baseline, verified)
            needs = _needs_approval(diff, verified, baseline)
            if needs and not approve_sensitive:
                raise PackStoreError(
                    "sensitive change(s) need --approve-sensitive: " + "; ".join(needs)
                )
            others = [
                a.verified for a in verify_active(home, trusted=trusted, today=today)
                if a.verified is not None and a.pack_id != pack_id
            ]
            _smoke_test(core, [*others, verified])
        except (PackVerifyError, PackStoreError, OSError) as exc:
            audit(home, "rollback", rollback_result=f"failed: {exc}", **base)
            raise
        old_state = state.model_copy(deep=True)
        history = [v for v in current.history if v != version] + [current.version]
        state.packs[pack_id] = InstalledPack(
            version=version,
            manifest_sha256=verified.manifest_sha256,
            classification=verified.manifest.classification,
            trust=verified.trust,
            installed_at=datetime.now(UTC),
            history=history,
        )
        audit(home, "rollback", manifest_hash=verified.manifest_sha256,
              rollback_result="committing", **base)
        _switch(home, old_state, state, pack_id, version)
        _final_audit(home, "rollback", "rolled back", manifest_hash=verified.manifest_sha256,
                     rollback_result="ok", **base)
        return diff


def remove(pack_id: str, *, home: Path | None = None) -> None:
    """Deactivate a pack. Extracted versions and archives are kept (history)."""
    _check_pack_id(pack_id)
    home = home or skos_home()
    with _locked(home):
        state = load_state(home)
        old_state = state.model_copy(deep=True)
        current = state.packs.pop(pack_id, None)
        if current is None and not (home / "active" / pack_id).is_symlink():
            raise PackStoreError(f"pack {pack_id!r} is not installed")
        _switch(home, old_state, state, pack_id, None)
        _final_audit(home, "remove", "removed", pack_id=pack_id,
                     old_version=current.version if current else None, new_version=None,
                     install_result="ok")
