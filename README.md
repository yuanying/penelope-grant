# penelope-grant

住人（保守を頼むエージェント）から届いた SSH の申請を、本人が Mac で 1 件ずつ確認し、Touch ID で期限付きの証明書に署名する道具です。申請を見るコンソールでは許可できません。

**許可中は対象の root を渡すと考えてください。** 対象と期限を制限しても、root が作った別の入口、コピーした資格、別の機械への侵入は防げません。期限で止まるのは新しいログインだけです。Touch ID の画面に署名内容は出ません。Mac と手元のコード・設定を信用できることが前提です。

**現在は `list`・`grant`・`deny` までです。** 申請を扱う `penelope-access` が別に必要です。ノードの設定・配布（`deploy`）と取り消し（`revoke`）は準備中で、呼んでも失敗します。接続を切れることを確認するまで本番で許可しないでください。

## 最初の準備

### 1. Mac に二つのリポジトリを置く

Touch ID と Secure Enclave のある Mac、macOS 標準の `sc_auth`・`ssh`・`ssh-keygen` と `/usr/lib/ssh-keychain.dylib`、Git、Make、Go（[go.mod](go.mod) の版以上）が必要です。本人が直接ログインし、時計を合わせます。Mac から申請先に SSH で入り、そこで `kubectl exec` できるようにします。ホスト鍵は管理画面などの別経路で照合してから `known_hosts` に登録してください。

```sh
mkdir -p ~/src
cd ~/src
git clone https://github.com/yuanying/penelope-grant.git
git clone git@github.com:yuanying/penelope-grant-config.git
cd penelope-grant
# 両方の内容・履歴を確認してから
make build
pg=$PWD/bin/penelope-grant
cfg=$HOME/src/penelope-grant-config
```

二つは親子にせず、控えの場所（`~/.local/state/penelope-grant/`）とも分けます。変数 `pg` と `cfg` は端末を開くたびに設定してください。バイナリは `bin/` から移しません。公開リポジトリにはコードだけ、**実際の値と環境固有の手順は非公開の `penelope-grant-config` とその README だけ**に置きます。鍵の参照と秘密はどちらにも入れません。

自動更新やバイナリ配布はありません。各 Mac で両方の差分を見てから checkout を更新し、コードを更新したら `make build` をやり直します。許可の際に GitHub への接続は不要です。開発用の確認は `make help`、`make test`、試験鍵での OpenSSH との接続部分の確認は `make test-openssh` です。

### 2. Mac ごとに署名する鍵を作る

CA はノードが信用する署名者です。Mac ごとに違うラベルにし、有効期限が重ならないよう作成時期をずらします。以下の `demo` などはすべて架空です。Mac の画面の端末で、既存ファイルを上書きしないよう、空の作業ディレクトリで行います。

```sh
umask 077
mkdir -p ~/.ssh
mkdir ~/.ssh/new-ca && cd ~/.ssh/new-ca
sc_auth create-ctk-identity -l demo -k p-256-ne -t bio
ssh-keygen -w /usr/lib/ssh-keychain.dylib -K -N ""
# PIN を聞かれたら空のまま Enter。Touch ID を確認する。
ssh-keygen -lf id_ecdsa_sk_rk_demo.pub
sc_auth list-ctk-identities -t ssh
# 指紋とラベルを照合し、この組だけを移す
mv -i id_ecdsa_sk_rk_demo id_ecdsa_sk_rk_demo.pub ~/.ssh/
cd ~/src/penelope-grant
```

`-K` でほかの鍵への参照も出る場合があります。作業ディレクトリに残ったものは確認して片付けてください。拡張子なしのファイルは Secure Enclave 内の鍵への参照です。コピーして共有したり `ssh-add` したりしません。CA を普段のログインにも使いません。`.pub` の最初の 2 欄だけを次の設定に使います。

### 3. 設定を書く

[架空の完全な JSON 例](docs/example.json) を参照し、`$cfg/grant.json` を作って非公開側でレビューし、コミットします。**例の公開鍵をそのまま信用しないでください。** 全項目が必須です。未知の項目、重複したキー、空の表、型の違いはエラーです。

| 場所 | 書く内容 |
| --- | --- |
| `cas[]` | `label` と `public_key`。Mac ごとに 1 行分の `sk-ecdsa-sha2-nistp256@openssh.com` 公開鍵。ラベルも鍵も重複不可 |
| `agents[]` | `name` は住人名、`user` はノードの専用ユーザー。どちらも住人間で重複不可。root、標準の管理ユーザー、所有者のアカウントは不可。`kinds` は `["ssh"]` |
| 申請先 | `destination` は `ログイン名@IP`。`kubectl` はコマンドを単語ごとに並べた配列。シェルの展開は不可。`namespace` と `pod` も指定 |
| 各住人の `targets[]` | `name`、IP の `address`、数値の `port`、照合済みの `host_keys`（公開鍵を注釈なしで 1 本ずつ）。同じ住人の中で対象名と IP は重複不可 |
| 対象の制約 | `source` は対象から見える送り元の CIDR。`group` が `single` なら単独のみ。それ以外は同じ組・同じ送り元の 1〜8 台をまとめられる。`warning` は本人向けの警告、`rules` は住人にも返す決まりの配列。秘密は入れない |

ラベル、住人名、対象名、組、名前空間、Pod 名は英小文字・数字・ハイフンで 1〜63 文字、両端は英数字です。公開鍵は種類と Base64 を空白一つで区切ります。対象のホスト鍵はその機械の画面か照合済みの SSH で読みます。`source` には NAT 後の値を使い、同一ホスト内だけ違う場合はその対象を `single` にします。

例の取り寄せ経路は次の形です。実行前に本人の SSH でも届くか確認します。`penelope-grant` は agent 転送を無効にし、接続を使い回しません。

```sh
ssh -T -a -S none -o StrictHostKeyChecking=yes admin@192.0.2.1 \
  sudo -n k3s kubectl --context=default -n lab exec -i helper-0 -c backend -- penelope-access list
```

### 4. ノードに配る（準備中）

本人の管理用 SSH を残し、1 台ずつ、住人専用ユーザー・sudo・そのユーザーだけの CA 公開鍵一覧・`住人名:対象名` の principal・失効一覧・転送禁止・ログインと終了の通知を設定する予定です。CA を全ユーザーに効かせてはいけません。`sshd -t` と `sshd -T -C` で適用範囲を調べ、reload 後も本人の新しい SSH が通ること、許可前・対象外・別ユーザー・期限後に入れないこと、取り消しで既存接続も切れることを確かめてから次へ進みます。配布コマンドはまだ使えません。

## ふだんの使い方

オプションは命令の**前**に置きます。住人が複数なら毎回 `--agent`、CA が複数なら署名時に `--ca` が必要です。

```sh
"$pg" --config "$cfg" --agent iris list
"$pg" --config "$cfg" --agent iris --ca demo --minutes 30 grant req-7
# 別の申請を断る場合
"$pg" --config "$cfg" --agent iris deny req-8
```

`list` は未確定の控え、保留中の申請と直近の履歴を表示します。申請期限は作成から 24 時間です。`grant` の署名内容は次のように表示されます（版と指紋は省略）。

```text
コード 3f2c1ab…
設定 9d04e7f…
CA demo SHA256:… 残り 90 日 (2027-03-23 12:00)
署名時の版: コード 3f2c1ab… / 設定 9d04e7f…
署名する中身（user / permit-pty のみ）
  ID iris/req-7  CA demo  専用ユーザー operator
  対象 iris:alpha (192.0.2.2:22)
  警告 他の機械の管理権限にも届く。
  決まり ["終わったら知らせる。"]
  期間 2026-12-23T11:55:00+09:00 から 2026-12-23T12:30:00+09:00 まで（30 分、開始は 5 分前）
  鍵 SHA256:…
  送り元 192.0.2.1/32

iris の説明（未確認）
  理由 "設定を戻す。5 分で直らなければ中止。"
  計画 "なし"  レビュー 未（自己申告）
署名する場合だけ申請 ID req-7 を入力:
```

1. 二つの版が確認したものか、上段の住人、CA、対象、送り元、期限、使い捨て鍵の指紋、警告、決まりを確認します。コンソールと違ったら止めます。下段の説明とレビューは住人の自己申告で、レビューは許可の条件ではありません。
2. 許すときだけ ID を入力し、Touch ID に応じます。やめるなら空で Enter。時間は申請以下の 10〜480 分、指定しなければ申請と 120 分の短い方です。開始だけ時計のずれを見込んで 5 分戻します。「渡した」が出れば応答を照合できました。
3. 断るときは `deny` で 1 行の理由を入力します。住人に渡るので秘密は書きません。CA は使いません。
4. 早く終わっても期限が来ても、取り消して既存の SSH も切ります。**`revoke req-7` は準備中**です。期限切れだけで閉じたとはみなしません。

## 困ったとき

- **署名できない**: `git status` と `git -C "$cfg" status`、ビルド時の版、設定の `grant.json` が追跡済みか、CA のラベルと公開鍵、時計、Touch ID を確認します。変更は確認してからコミットし直し、再ビルドします。SSH 越しには署名しません。期限が来たら別の Mac を使います。両方使えなければ本人が自分の SSH で作業します。
- **返せたか分からない**: 署名前に Mac の `~/.local/state/penelope-grant/` に「未確定」で記録し、証明書を検証して追記します。応答が確認できないときは同じ内容を一度だけ再送します。なお不明なら **渡ったものとして扱い、控えを消さず、再署名しません**。`list` は通信に失敗しても未確定を表示します。署名を途中で取り消した場合も控えが残り得ます。
- **閉じられない**: 取り消しは準備中です。本人の管理経路で対象を隔離し、失効と既存接続の切断を確認できない対象は開いたままと扱います。別の Mac には控えがありません。将来の `revoke` は控えがなければ申請先から公開鍵を取り、取れないときは `revoke --all` でその住人の CA 全部を止める予定です。
- **Mac を失った／乗っ取りを疑う**: 健全な端末から対象を隔離し、全対象で該当 CA の信用を止め、認証済みの接続も切ります。`revoke --all` もまだ使えません。疑わしい CA は待たずに交換します。健全な CA でも再信用は最後の署名から 8 時間以上待ち、すべての証明書が切れてからです。unit・timer・cron・コンテナ、コピーされた鍵や管理資格は失効だけでは戻りません。影響先の資格を更新し、必要ならノードを入れ直します。

## 鍵の作り直し

`sc_auth list-ctk-identities -t ssh` の期限（作成から約 1 年）を確認します。残り 30 日未満は警告します。ほかの Mac の鍵や読めない形式は「期限不明」です。鍵のある Mac で直接確認してください。

1. 期限の前、または Mac の入れ替え時に、新しい Mac または同じ Mac で別ラベルの鍵を作ります。
2. 古い鍵を残して新しい公開鍵を `cas` に加え、レビューとコミットを経て 1 台ずつ配ります（配布は準備中）。
3. 新しい鍵で 1 台に許可し、ログインと取り消しを確認します。古い証明書が全部切れた後、古い公開鍵を一覧から外して配り、古い Mac 上の鍵を削除します。紛失・侵害なら通常の移行ではなく上の緊急手順です。
4. **YubiKey の追加は準備中**です。タッチと PIN の両方を毎回求めることを確認してから別の CA として加える予定です。今の署名経路は Mac 専用です。

設計の理由は [ADR-0001](docs/adr/0001-confirm-ssh-grants-locally.md) にあります。
