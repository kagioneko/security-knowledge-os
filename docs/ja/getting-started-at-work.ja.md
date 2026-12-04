# 会社で使いはじめる

> English: [getting-started-at-work.md](../getting-started-at-work.md)（英語版が正本です。食い違いがあれば英語版に従ってください）

会社の中で SKOS を使うための実用的な手順です。チームの AI ツールが使う MCP サーバーを、
**導入する前に**確認し、その後も CI で確認し続けます。

SKOS は評価の*支援*ツールです。何かが安全だと証明するものではありません。証拠を集め、
ルールと照らし合わせ、判断できなかったことを明示し、最終判断を人に渡します
（[セキュリティ上の注意](../../README.md#security-disclaimer--scope)を参照）。

SKOS のインストールとパックのダウンロード（手順1・2）にはネットワークが必要です。その後の
スキャンと評価は、LLM 層を無効のままにしている限り**オフライン**で動きます（`SKOS_LLM_PROVIDER`
の既定値は `none`）。環境変数や `.env` ファイルで外部のプロバイダー（`anthropic`、`openai`）が
指定されていないか確認してください。指定されていると、評価用のデータがそのプロバイダーに送られます。

## 1. インストール（Python 3.12 以上）

```bash
python3 -m venv .venv
.venv/bin/pip install security-knowledge-os
.venv/bin/skos --help
```

## 2. MCP 確認用のルールパックを入れる

MCP 用と「能力の組み合わせ」用のルールは、署名付きの **Update Pack** として
[kagioneko/skos-packs](https://github.com/kagioneko/skos-packs/releases) で配布しています。
ダウンロードして検証してから入れます。

```bash
# GitHub CLI を使う場合（リリースページから .zip を手で落としてもよい）
gh release download mcp-2026.10.0      -R kagioneko/skos-packs -D packs
gh release download capgraph-2026.10.0 -R kagioneko/skos-packs -D packs

.venv/bin/skos pack verify packs/mcp-2026.10.0.zip        # -> OK ... trust=signed
.venv/bin/skos pack install packs/mcp-2026.10.0.zip
.venv/bin/skos pack install packs/capgraph-2026.10.0.zip
.venv/bin/skos pack list
```

パックは `~/.local/share/skos` に入ります。`skos pack rollback` / `skos pack remove` で
元に戻せます。

## 3. MCP の設定ファイルを調べる

AI クライアントが使っている MCP の設定ファイル（`.mcp.json`、`claude_desktop_config.json` など）を
`skos scan mcp` に渡します。**サーバーごとに1つ**評価用の入力ファイルを書き出し、`--assess` を
付けるとそれぞれを評価します。

```bash
.venv/bin/skos scan mcp path/to/.mcp.json --out skos_inputs --assess --client claude-code
```

出力例（filesystem サーバーと、トークンを設定ファイルに直接書いた GitHub サーバーの例）:

```
filesystem  skos_inputs/filesystem.yaml  (8 unknown)  -> CONDITIONAL  [capability=UNKNOWN, exposure=UNKNOWN, impact=UNKNOWN, defense=WARN]
github      skos_inputs/github.yaml      (6 unknown)  -> FAIL         [capability=-, exposure=UNKNOWN, impact=FAIL, defense=WARN]
(agent)     skos_inputs/_agent.yaml      (3 unknown)  -> UNKNOWN      [combinations=UNKNOWN]
```

- `--client claude-code` を付けると、クライアント自身が持つ組み込みツールもエージェントの能力に数えます。
  `--client` がないとき、SKOS は「この能力はない」とは言いません。
- もう一度スキャンすると、`--out` のファイルは**上書き**されます。その場で編集しないでください（手順4を参照）。
- 設定ファイル内の秘密情報の**値**は、書き出したファイルにはコピーされません（`secrets_in_config: true`
  のような事実だけを記録します）。それでも、書き出したファイルは社内の構成情報なので社内扱いにしてください。

## 4. 設定ファイルからは分からないことを埋めて、もう一度評価する

書き出した各 YAML には、設定ファイルから読み取れなかった事実が `null` で並んでいます
（たとえば `auth_required`、`token_scope`、`per_call_approval`）。次のスキャンで `skos_inputs` は
上書きされるので、先に別のフォルダへコピーし、コピーの方に分かることを埋めてから評価します。

```bash
mkdir -p skos_answers
cp skos_inputs/*.yaml skos_answers/
# コピーを編集してから、1つずつ評価する。例:
.venv/bin/skos assess skos_answers/github.yaml --only-pack mcp
.venv/bin/skos assess skos_answers/_agent.yaml --only-pack capgraph   # エージェント全体
```

回答が確認され、残るように、`skos_answers/` は非公開のリポジトリで管理してください。

レポートには指摘とその理由が出ます。最初は `UNKNOWN` が多く出ますが、これは「証拠が足りない」という
意味で、「安全」という意味ではありません。事実を埋めると `PASS`・`WARN`・`FAIL` に変わります。

結果の読み方:

| 結果 | 意味 |
|---|---|
| `FAIL` | 与えた証拠でルールに当たった。直すか、リスクを受け入れることを明示して記録する。 |
| `WARN` | 弱めの問題、または防御が足りない。確認する。 |
| `UNKNOWN` | 証拠が足りない。`null` の事実を埋める。 |
| `CONDITIONAL` | `FAIL` はないが `WARN` が1つ以上ある。その警告を確認する。使うかどうかは、残っている `UNKNOWN` も含めて人が判断する。 |
| `PASS` | **評価した範囲と証拠の中では**大きな問題がない。安全の保証ではない。 |

`human_review_required: True` は、名前のある担当者が判断する必要があるという意味です。
SKOS が自分で導入を承認することはありません。

## 5. CI に組み込む

`--strict` を付けると `FAIL` が終了コードに反映されるので、危ない MCP 設定がマージされる前に
パイプラインを止められます。CI のジョブの中でもパックを入れて検証し（手順2）、`--client` は手順3と
同じものを指定してください。

書き出した `skos_inputs/` も、`skos_answers/` と並べてコミットしておきます（どちらも非公開の
リポジトリで）。スキャン結果は毎回同じ中身になります。SKOS のバージョンとオプションが同じなら、差分は
SKOS が記録する事実が変わったという意味です。CI では SKOS のバージョンを固定し
（`pip install security-knowledge-os==<バージョン>`）、更新したときはそれ自体を1つの変更として確認してください。

```bash
set -euo pipefail   # どれか1つでも失敗したらそこで止める

# パックがないとスキャンは "not assessed" と表示して終了コード 0 になるので、先に確認する
packs=$(.venv/bin/skos pack list)
grep -qE '^\s+mcp\s.*signed'      <<<"$packs" || { echo "mcp pack missing"; exit 1; }
grep -qE '^\s+capgraph\s.*signed' <<<"$packs" || { echo "capgraph pack missing"; exit 1; }

.venv/bin/skos scan mcp .mcp.json --out skos_inputs --assess --client claude-code --strict
# 終了コード 0 = FAIL なし（UNKNOWN・CONDITIONAL があっても 0）
#            1 = サーバーかエージェント全体が FAIL、または評価が最後まで終わらなかった（POLICY_BLOCKED など）
#            2 = 使い方・入力の誤り（設定ファイルが存在しないなど）

# サーバーが変わった・増えた・消えたときは確認が要る。回答を見直し、両方のフォルダをコミットする
git diff --exit-code -- skos_inputs

# エージェント全体（_agent.yaml）も含め、書き出したすべての入力に回答済みのコピーが要る
for g in skos_inputs/*.yaml; do
  n=$(basename "$g")
  [ -f "skos_answers/$n" ] || { echo "no answers for $n"; exit 1; }
done

# スキャンと同じルールで回答を評価する。`assess --strict` は CONDITIONAL・UNKNOWN でも止まり
# （終了コード 1）、POLICY_BLOCKED では終了コード 3。
for f in skos_answers/*.yaml; do
  if [ "$(basename "$f")" = _agent.yaml ]; then pack=capgraph; else pack=mcp; fi
  .venv/bin/skos assess "$f" --only-pack "$pack" --strict
done
```

`git diff` は、まだ追跡していない新しいファイルには反応しません。新しいサーバーは、書き出した
入力ごとに回答ファイルがあるかを確かめるループで見つかります。

差分に出るのは、SKOS が記録する事実の変化だけです。設定を変えても書き出したファイルが変わらない
こともあります（たとえば、範囲がもともと「不明」の filesystem サーバーにフォルダを1つ足したとき）。
MCP の設定ファイルそのものの変更も、ふだんのコードレビューで確認してください。

`--strict` を付けないと、FAIL があってもどちらのコマンドも終了コードは 0 です。CI では必ず `--strict`
を付けてください。終了コード 0 は「評価した範囲に FAIL がない」という意味で、「安全」という意味ではありません。

機械で読めるレポートを残したいときは `skos assess FILE --json` を使います。

## 6. 自社のルールを足す

会社独自のルールは、自前の Update Pack として配れます（`skos pack build` で作り、署名し、
同じ手順で入れます）。形式は [pack-schema.md](../pack-schema.md)（英語）にあります。
社内のポリシーが書かれたものになるので、非公開のリポジトリで管理してください。

## 導入前のチェックリスト

- [ ] パックは入れる前に検証した（`skos pack verify` が `trust=signed` を表示）。
- [ ] 書き出した入力ファイルとレポートは、社内の構成資料と同じ場所に保管した。
- [ ] すべての `FAIL` は、直したか、名前のある責任者が書面で受け入れた。
- [ ] `UNKNOWN` は答えたか、未解決の質問として記録した。
- [ ] 自社のセキュリティ方針・AI 利用方針と照らし合わせた。SKOS はその確認を助けるもので、置き換えるものではない。
