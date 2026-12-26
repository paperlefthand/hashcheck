# hashcheck

[English](README.md)

ダウンロードしたファイルを、Web ページからコピーしたハッシュでそのまま検証します。

```text
$ hashcheck ubuntu-24.04.iso <ダウンロードページからコピーしたハッシュ>
OK      ubuntu-24.04.iso (sha256)
```

ファイル名とハッシュを、この順に渡します。hashcheck がアルゴリズムを判定してファイルのハッシュを計算し、一致するかどうかを表示します。

## なぜ作ったか

`sha256sum -c` などのコマンドは、チェックサムの「行」（`HASH  FILE`）を入力に取ります。そのため、ダウンロードページからコピーしたハッシュを検証するには、まずその形の行を作り、さらに合った `*sum` コマンドを選ぶ必要があります。hashcheck は、ファイルとハッシュをそのまま受け取ります。

- アルゴリズムはハッシュから判定します。MD5、SHA-1、SHA-224、SHA-256、SHA-384、SHA-512 は桁数で、それ以外は接頭辞で判定します。
- ハッシュは、裸の 16 進、`sha256:<hex>`、HTML や npm で使われる [Subresource Integrity](https://www.w3.org/TR/SRI/) の形式（`sha256-<base64>`）で受け付けます。
- 大文字・小文字の違い、前後の空白、コピーのときに紛れ込む見えない文字（ゼロ幅スペースなど）は無視します。
- 複数のファイルを一度に検証できます。すべて一致したかどうかは終了コードで分かるので、スクリプトからも使えます。

## インストール

Cargo を使う場合:

```sh
cargo install hashcheck
```

最新リリースのインストーラースクリプトを使う場合:

```sh
# Linux / macOS
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/paperlefthand/hashcheck/releases/latest/download/hashcheck-installer.sh | sh
```

```powershell
# Windows
powershell -ExecutionPolicy Bypass -c "irm https://github.com/paperlefthand/hashcheck/releases/latest/download/hashcheck-installer.ps1 | iex"
```

[GitHub Releases](https://github.com/paperlefthand/hashcheck/releases) から、使っている環境向けのアーカイブをダウンロードすることもできます。バイナリは、Linux の x86_64 と aarch64（glibc 版と静的リンクの musl 版）、macOS の x86_64 と aarch64、Windows の x86_64 向けに用意しています。

インストールされるコマンドは `hashcheck` だけです。短い名前で使いたい場合は、シェルの設定ファイルにエイリアスを追加してください。

```sh
alias hc=hashcheck
```

### リリースの検証

各アーカイブには、`.sha256` ファイルと [GitHub の artifact attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations) が付いています。アーカイブがこのリポジトリのリリース用ワークフローでビルドされたことは、次のコマンドで確かめられます。

```sh
gh attestation verify hashcheck-x86_64-unknown-linux-gnu.tar.xz --repo paperlefthand/hashcheck
```

インストーラースクリプトには、ビルドの attestation は付いていません。リリースは[公開後に変更できない設定](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)なので、ダウンロードしたスクリプトが最新リリースで公開されたものと同じことは、次のコマンドで確かめられます。

```sh
gh release verify-asset hashcheck-installer.sh --repo paperlefthand/hashcheck
```

## 使い方

```text
hashcheck [OPTIONS] <FILE> <HASH> [<FILE> <HASH>...]

Options:
  -a, --algo <ALGO>  裸の 16 進に使うアルゴリズム（既定: 桁数から判定）
                     md5, sha1, sha224, sha256, sha384, sha512, sha512-224, sha512-256
  -q, --quiet        不一致、警告、エラーだけを出す
      --no-warn      MD5 と SHA-1 の警告を出さない
  -h, --help         ヘルプを表示する（--help で詳しく表示）
  -V, --version      バージョンを表示する
```

以下の例では、中身が `abc` のファイルを使います。

```console
$ printf abc > abc.txt
$ hashcheck abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
OK      abc.txt (sha256)
```

一致しないときは、両方のハッシュを表示します。

```console
$ hashcheck abc.txt e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
FAILED  abc.txt (sha256)
  expected: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  actual:   ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
$ echo $?
1
```

### ハッシュの形式

| 形式 | 例 |
|---|---|
| 裸の 16 進 | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `<algo>:<hex>` | `sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| SRI | `sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=` |

```console
$ hashcheck abc.txt 'SHA-256: BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD'
OK      abc.txt (sha256)
$ hashcheck abc.txt sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=
OK      abc.txt (sha256)
```

アルゴリズム名は、`SHA-256` や `SHA-512/256` のように、Web ページでよく使われる書き方でもかまいません。大文字・小文字は区別しません。

裸の 16 進は、桁数でアルゴリズムを判定します。

| 桁数 | アルゴリズム |
|---|---|
| 32 | MD5 |
| 40 | SHA-1 |
| 56 | SHA-224 |
| 64 | SHA-256 |
| 96 | SHA-384 |
| 128 | SHA-512 |

対応していないアルゴリズムのハッシュが、同じ桁数になることもあります。たとえば、SHA3-256 のハッシュや、既定の長さの BLAKE3 のハッシュも 64 桁です。裸の 16 進では SHA-256 と見分けられないため、ファイルが壊れていなくても `FAILED` になります。思いがけず `FAILED` になったときは、ページに書かれているアルゴリズム名を確かめてください。

SHA-512/224 と SHA-512/256 は、SHA-224・SHA-256 と桁数が同じです。そのため、`-a` か接頭辞で指定したときだけ使います。

```console
$ hashcheck -a sha512-256 abc.txt 53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23
OK      abc.txt (sha512-256)
$ hashcheck abc.txt sha512-256:53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23
OK      abc.txt (sha512-256)
```

SRI 形式で使えるのは、Subresource Integrity が定める `sha256`、`sha384`、`sha512` の 3 つです。base64 のパディングは、あってもなくてもかまいません。

### 複数のファイル

FILE と HASH の組を続けて渡します。途中で不一致があっても、すべての組を検証します。

```console
$ printf '' > empty.txt
$ hashcheck abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad empty.txt e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
OK      abc.txt (sha256)
OK      empty.txt (sha256)
```

`-q` を付けると、問題があったものだけを表示します。

```console
$ hashcheck -q abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad empty.txt e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### 標準入力

FILE に `-` を渡すと、標準入力から読みます。たとえば、ダウンロードしながら検証できます。

```console
$ printf abc | hashcheck - ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
OK      - (sha256)
```

### MD5 と SHA-1

MD5 と SHA-1 のハッシュも検証します。ただし、これらで分かるのは偶然の破損だけで、意図的な改ざんは見抜けません。そのため、hashcheck は警告を出します。`--no-warn` を付けると、警告を出しません。

```console
$ hashcheck abc.txt 900150983cd24fb0d6963f7d28e17f72
warning: MD5 is not collision-resistant; it detects corruption but not tampering
OK      abc.txt (md5)
$ hashcheck --no-warn abc.txt 900150983cd24fb0d6963f7d28e17f72
OK      abc.txt (md5)
```

### 引数の順番を間違えたとき

順番は常に FILE、HASH です。逆になっているように見えるときは、推測で処理せずに、そのことを知らせます。

```console
$ hashcheck ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad abc.txt
error: arguments look reversed. did you mean: hashcheck abc.txt ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad?
```

### 出力と終了コード

結果は標準出力に、警告とエラーは標準エラー出力に出します。色を付けるのは端末に出すときだけで、環境変数 `NO_COLOR` を設定すると色を付けません。ファイル名に含まれる改行などの制御文字は、`\n` のようにエスケープして表示します。

| 終了コード | 意味 |
|---|---|
| 0 | すべてのファイルが一致した。 |
| 1 | 一致しないファイルが 1 つ以上あった。 |
| 2 | 引数が正しくない、または読めないファイルがあった。 |

パースできない HASH が 1 つでもあると、hashcheck はそのすべてを報告し、ファイルを 1 つも読まずに終了コード 2 で終わります。

## 対応していないもの

SHA-3、BLAKE2/BLAKE3、CRC などの暗号学的でないチェックサム、`SHA256SUMS` のようなチェックサムファイルの入力、署名の検証（GPG、minisign）には対応していません。このうちいくつかは、今後のバージョンで対応するかもしれません。

## 最低限必要な Rust のバージョン

最低限必要な Rust のバージョン（MSRV）は 1.88 です。依存クレートがより新しい Rust を必要とする場合は、MSRV を上げることがあります。上げるときはマイナーバージョンを上げ（例: 0.1.x → 0.2.0）、[変更履歴](CHANGELOG.md)に記載します。

## ライセンス

次のどちらかのライセンスを選んで利用できます。

- Apache License, Version 2.0（[LICENSE-APACHE](LICENSE-APACHE) または <https://www.apache.org/licenses/LICENSE-2.0>）
- MIT ライセンス（[LICENSE-MIT](LICENSE-MIT) または <https://opensource.org/licenses/MIT>）

あなたが明示的に別段の意思を示さない限り、Apache-2.0 ライセンスの定義に従ってこの成果物に含める目的で意図的に提出された貢献は、追加の条件なしに、上記のデュアルライセンスの下で提供されるものとします。
