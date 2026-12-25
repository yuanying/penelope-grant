# penelope-grant

住人（保守を頼むエージェント）から届いた SSH と kubectl の申請を、本人が 1 件ずつ確認し、Mac の Touch ID または Linux の端末で打つパスフレーズで期限付きの証明書に署名する道具です。申請を見るコンソールでは許可できません。設定した組に限り、本人から直接 kubectl の権限も期限付きで渡せます。

**許可中は対象の root を渡すと考えてください。** 対象と期限を制限しても、root が作った別の入口、コピーした資格、別の機械への侵入は防げません。期限で止まるのは新しいログインだけです。Touch ID の画面に署名内容は出ません。署名する端末と手元のコード・設定を信用できることが前提です。

申請を扱う `penelope-access` が別に必要です。ノードへの配布・取り消しは本人の管理用 SSH で行います。各ノードから Slack にログインと終了を直接知らせます。通知の到着、許可前の拒否と取り消しまでを試験環境で確認するまでは本番で使わないでください。

**`kube` の申請を有効にする前に、使うすべての端末でコードを更新し、ビルドし直してください。** SSH しか読めない版は、`kube` が 1 件でもあると `list` 全体を読めません。

**ファイルの CA、複数の送り元、または `requests` を設定に足す前に、署名する端末のすべてでコードを更新し、ビルドし直してください。** 古い版は設定全体を断るため、緊急の `revoke` も使えません。

## 最初の準備

### 1. 署名する端末に二つのリポジトリを置く

OpenSSH の `ssh`・`ssh-keygen`、Git、Make、Go（[go.mod](go.mod) の版以上）が必要です。Mac では Touch ID と Secure Enclave、macOS 標準の `sc_auth` と `/usr/lib/ssh-keychain.dylib` が必要です。本人が直接ログインします。Linux では SSH 越しでも、本人が操作する端末があれば使えます。コードと設定はエージェントの作業用とは別に置きます。時計を合わせ、各端末から申請先に SSH で入り、そこで `kubectl exec` できるようにします。ホスト鍵は管理画面などの別経路で照合してから `known_hosts` に登録してください。

```sh
mkdir -p ~/src
cd ~/src
git clone https://github.com/yuanying/penelope-grant.git
git clone git@github.com:yuanying/penelope-grant-config.git
cd penelope-grant
# 両方の内容・履歴を確認してから
make build
mkdir -p ~/bin
ln -s "$PWD/bin/penelope-grant" ~/bin/penelope-grant
```

二つは親子にせず、控えの場所（`~/.local/state/penelope-grant/`）とも分けます。コードの版を確認するため、バイナリは checkout の `bin/` から移しません。`~/bin` にはコピーせず、上のようにシンボリックリンクを張ります。公開リポジトリにはコードだけ、**実際の値と環境固有の手順は非公開の `penelope-grant-config` とその README だけ**に置きます。鍵の参照と秘密はどちらにも入れません。

シェルの設定（zsh なら `~/.zshrc`）に次の行を追加し、新しい端末を開きます。`~/bin` がすでに PATH にあれば 1 行目は不要です。

```sh
export PATH="$HOME/bin:$PATH"
export PENELOPE_GRANT_CONFIG="$HOME/src/penelope-grant-config"
```

`PENELOPE_GRANT_CONFIG` には、ファイルではなく設定リポジトリのルートを指定します。`penelope-grant --config /path/to/config list` のように指定すると `--config` が優先されます。空文字は未指定として扱い、どちらも指定しなければエラーになります。

自動更新やバイナリ配布はありません。各端末で両方の差分を見てから checkout を更新し、コードを更新したら `make build` をやり直します。許可の際に GitHub への接続は不要です。開発用の確認は `make help`、`make test`、試験鍵での OpenSSH との接続部分の確認は `make test-openssh` です。

### 2. 端末ごとに署名する鍵を作る

CA はノードが信用する署名者です。端末ごとに違うラベルにし、有効期限が重ならないよう作成時期をずらします。以下の `demo` などはすべて架空です。

#### Mac の CA

Mac の画面の端末で、既存ファイルを上書きしないよう、空の作業ディレクトリで行います。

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

#### Linux の端末の CA

本人が自分の端末で作ります。例の `portable` は未使用のラベルに替えます。

```sh
umask 077
mkdir -p ~/.config/penelope-grant/ca
ssh-keygen -t ed25519 -a 256 -C "" -f ~/.config/penelope-grant/ca/portable
```

- パスフレーズは無作為に選んだ 5 語以上か同等の強さで、20 文字以上にします。使い回さず、問いにだけ打ちます。`-N`、環境変数、履歴、端末上のファイルに残しません。
- 本人所有の `ca` ディレクトリ（0700）と通常ファイル（0600）を使い、リンクは使いません。`~/.ssh` や ssh-agent に入れず、コピーやバックアップを作りません。エージェントにはこの場所の読み取りも禁止し、渡すのは `.pub` の公開鍵だけです。
- ファイルを読まれると、パスフレーズを何度でも試されます。同じユーザーで動くものによる入力の盗み取りやプログラムの差し替えは防げません。鍵とパスフレーズが両方漏れると、CA を外すか失効させるまで署名され得ます。設定の期限をノードは検査しません。
- この端末の CA だけを疑うときは、設定から外す前に健全な端末で `penelope-grant revoke --ca portable` を実行します。期限切れでも失効できます。疑いが 1 本に絞れなければ `revoke --all` を使います。

### 3. 設定を書く

[架空の完全な JSON 例](docs/example.json) を参照し、`$PENELOPE_GRANT_CONFIG/grant.json` を作って非公開側でレビューし、コミットします。**例の公開鍵をそのまま信用しないでください。** SSH だけならトップレベルの `kube` は不要です。未知の項目、重複したキー、型の違いはエラーです。

| 場所 | 書く内容 |
| --- | --- |
| `cas[]` | `label` と `public_key`。ラベルも鍵も重複不可。公開鍵の種類で署名の仕方が決まります。Mac は `sk-ecdsa-sha2-nistp256@openssh.com`（`~/.ssh/id_ecdsa_sk_rk_<label>`、`expires` 禁止）。Linux は `ssh-ed25519`（`~/.config/penelope-grant/ca/<label>`、`expires` に作成の 1 年後を `YYYY-MM-DD` で指定、UTC のその日いっぱい有効） |
| `agents[]`（SSH を渡す住人） | `name` は住人名、`user` はノードの専用ユーザー。どちらも住人間で重複不可。root、標準の管理ユーザー、所有者のアカウントは不可。`kinds` は `["ssh"]` |
| 申請先 | `destination` は `ログイン名@IP`。`kubectl` はコマンドを単語ごとに並べた配列。シェルの展開は不可。`namespace` と `pod` も指定 |
| SSH を渡す住人の `targets[]` | `name`、本人のログイン名 `admin`、IP の `address`、数値の `port`、照合済みの `host_keys`（公開鍵を注釈なしで 1 本ずつ）。同じ住人の中で対象名と IP は重複不可 |
| 対象の制約 | `source` は対象から見える送り元の CIDR 文字列、または重なりのない CIDR の配列（1 件以上）。配列は記載順にコンマでつないで確認・署名・照合し、配布時は各送り元で sshd の設定を検査。`group` が `single` なら単独のみ。それ以外は同じ組・同じ送り元の 1〜8 台をまとめられる。`warning` は本人向けの警告、`rules` は住人にも返す決まりの配列。秘密は入れない |

ラベル、住人名、対象名、組、名前空間、Pod 名は英小文字・数字・ハイフンで 1〜63 文字、両端は英数字です。公開鍵は種類と Base64 を空白一つで区切ります。`user` と `admin` は英小文字または `_` で始まり、英小文字・数字・`_`・`-` で 32 文字以内です。専用ユーザーを管理用や取り寄せ用のログイン名に使えません。対象のホスト鍵はその機械の画面か照合済みの SSH で読みます。`source` には NAT 後の値を使い、同一ホスト内だけ違う場合はその対象を `single` にします。

例の取り寄せ経路は次の形です。実行前に本人の SSH でも届くか確認します。`penelope-grant` は agent 転送を無効にし、接続を使い回しません。

```sh
ssh -T -a -S none -o StrictHostKeyChecking=yes admin@192.0.2.1 \
  sudo -n k3s kubectl --context=default -n lab exec -i helper-0 -c backend -- penelope-access list
```

**すべての端末でコードを更新・ビルドしてから** `kube` や kubectl 専用の住人を追加します。古い版は未知の欄を断り、緊急の取り消しもできなくなるためです。住人名 `kube-issuer` と `penelope-issuer`、ログイン名 `penelope-issuer` は予約です。

- kubectl 専用の住人（例の `jade`）は `kinds: []` とし、`user` と `targets` を書かず、`kube.permissions` に少なくとも 1 組登録します。`namespace` と `kubectl` は必須です。`pod` は省略できます。この住人には申請の `grant`・`deny`・申請 ID の `revoke`、ノードの `deploy`・`undeploy`・`notify-test` は使えません。
- SSH と kubectl の申請先を配送先から分けるには、例の `coral` のように `requests` に取り次ぎ用の `kubectl` と `pod` を指定します。`namespace` は共通です。住人直下の `kubectl`・`destination`・`pod` は配送だけに使い、直下の `pod` を省くと annotation は更新しません。`requests` は SSH の住人だけに指定でき、省けば従来どおり直下の設定を共用します。
- `requests.destination` に `ログイン名@IP` を書くと、その台で取り寄せ・応答します。省くには `kube` が必要です。全住人の対象から `control_plane` の管理用接続先とホスト鍵を引き、設定順に試します。接続失敗または終了コード 1 のときだけ次の台へ移り、応答は同じ内容を送ります。2・3・4 はその場で終了します。
- kubectl 専用の住人と `requests` を使う住人は、配送の `destination` も省けます。その場合、本人の管理用 SSH と設定のホスト鍵で、発行に使う台で書き込みの事前確認と配送を行い、閉鎖に応答した台で掃除します。`kubectl` には例のように `/opt/bin/kubectl` と発行役用の `--kubeconfig` を指定します。
- `kube.cluster` はクラスタ名、`control_plane` は登録済み対象名の配列（発行に使う順）。同じ名前の管理用 SSH 接続先・ホスト鍵は住人間で揃えます。発行役のために住人の SSH 対象を増やさないでください。
- `server` と `port` は API server の IP と HTTPS ポート。`namespace` は発行専用の名前空間です。
- `permissions[]` は `agent` と `name`（権限名、40 文字以内）の表です。`<agent>-<name>` を ServiceAccount と印（空の Secret）の共通名にし、重複を断ります。届け先は住人の `namespace` にある `secret` のキー `name`。`context` は利用時の名前、`description` と `after_close` は権限の説明と閉じた後の確認事項です。申請の `kinds` は変えません。

### 4. Slack の通知先を用意する

1. 送り元 IP や申請 ID を見せてよい人だけのチャンネルを作ります。Slack のアプリ管理画面で対象ワークスペースにアプリを作り、[Incoming Webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) を有効にします。
2. 「Add New Webhook to Workspace」でチャンネルを選び、投稿を許可します。発行された Webhook URL は投稿権限そのものです。**設定 JSON・リポジトリ・コマンド・環境変数には入れません。** 配布時だけ端末で非表示の問いに入力します。画面や入出力を記録する端末、標準入力を記録する sudo は使わず、貼り付け後はクリップボードを消してください。
3. 各ノードからクラスタを介さずに DNS と `hooks.slack.com` への HTTPS（443）が使え、時刻と信頼するルート証明書が正しいことを確認します。ノードごとに URL を分けると、漏れたときに個別に失効できます。**許可中の root は URL を読め、偽の通知を投稿したり通知を止めたりできます。**

### 5. ノードに配る

Ubuntu 24.04 / Debian 13（amd64・arm64）で、OpenSSH サーバー（`ssh.service`、PAM、`sshd_config.d/*.conf` の読み込み）、systemd と logind、sshd の認証成功を記録する journal（標準の INFO・SHA256 指紋）、sudo（`/etc/sudoers.d` の読み込み）、ユーザー管理コマンド、`/usr/bin/python3` と標準ライブラリ、ホストの `/proc` が必要です。専用ユーザー・同名のファイルや HOME を先に作らないでください。

1. 本人が対象の管理用 SSH を別の端末にも 1 本残します。管理接続は `admin@address` と `port` に直結し、設定の `host_keys` だけを信用します。SSH 設定ファイルや多重化、転送は使いません。標準の鍵かローカルの ssh-agent にある**管理用の鍵**で対話なしに入り、`sudo -n` で管理できることを確認します。
2. 下のように **1 台ずつ**実行します。コード・設定とも確認したコミットのままにします。実行前の差分で UID・HOME・CA・principal・sudo・sshd を確認し、90 秒以内に対象名を入力します。やめるときは空で Enter。例は版・CA 表示と差分の一部を省略しています。

```sh
penelope-grant --agent iris deploy alpha
```

```text
deploy alpha (keeper@192.0.2.2:22)
  "+ operator uid=59999 HOME=/var/lib/penelope-grant-operator"
  ...
  "/etc/ssh/penelope-grant/operator/principals"
  "+ iris:alpha"
  "/etc/sudoers.d/penelope-grant-operator"
  "+ operator ALL=(ALL:ALL) NOPASSWD: ALL"
  ...
実行する場合だけ対象名 alpha を入力: alpha
Slack Incoming Webhook URL（非表示）:
```

初回は対象名の確認に続いて 90 秒以内に URL を入力します。SSH の標準入力で渡し、ノードの `/etc/ssh/penelope-grant/<user>/webhook` に root 専用（0600）で置きます。通常の再配布では聞きません。

3. 専用ユーザーはユーザーにも実行中のプロセスにも使われていない UID（59999 から 59000 まで降順に選択）、パスワードなし、root 所有の HOME です。`/etc/ssh/penelope-grant/<user>/` に CA 公開鍵・principal・失効一覧と管理記録、`/etc/ssh/sshd_config.d/90-penelope-grant-<user>.conf` にそのユーザーだけの設定を置きます。通常の公開鍵と転送は無効です。ファイルとアカウントは再実行のたびに照合し、失効一覧を配り直しで空にしません。
4. 管理接続を開いたまま `visudo -c`、`sshd -t`、`sshd -T -C` で専用ユーザーと他のユーザーへの適用範囲を確認し、reload 後に別の新しい管理接続で sudo まで試します。失敗時は変更を戻して reload します。全体設定・Include・Match の順序・防火壁は自動修正しません。異常終了や通信断では復旧も未確認です。残してある管理接続でファイルとサービスを点検してください。
5. 以下の試験でチャンネルに `iris:alpha test` と時刻が届くことを確認します。管理接続が通り、許可前・別の対象・別のユーザー・期限後のログインが拒否されること、許可中だけ sudo が使え、下の取り消しで既存接続も切れること、実際のログインと終了も通知されることを確認してから次へ進みます。

```sh
penelope-grant --agent iris notify-test alpha
```

通知サービス `penelope-grant-notify-operator.service`（末尾は専用ユーザー名）は sshd と独立して動きます。認証した接続ごとに、住人と対象、`login`（認証時）または `end`（接続ごとの sshd の終了を検出した時）、UTC 時刻、送り元 IP とポート、証明書 ID と鍵の指紋を知らせます。sshd の `Accepted` 行から署名した CA が読めれば、`login` と `end` の両方に種類と指紋（`ca=ED25519 SHA256:…` など）も付きます。既存のノードには `deploy` で通知サービスを配り直してください。認証方式や記録の書式が想定と違って詳細を読めない場合も、開始と終了を `details=unparsed` とともに知らせるので、ノードの journal を確認してください。`ssh -N` を含み、多重化したコマンドごとには鳴りません。sudo の引数やコマンドは送りません。

送れない間もログインできます。未送信分はノード上の `notify.json` に保存して 5 秒後から順に再送します。住人ごとに 256 件までで、超えたら古い通知から捨て、次の投稿に `dropped=件数` を付けます。同時に追跡できる接続も 256 本までで、超過した分の終了もこの件数に含めます。応答が失われると重複することがあり、読み取る前に journal から消えた記録は拾えません。テスト送信は即時の 1 回だけで、失敗しても再送しません。

**URL を替えるとき**は新しい Webhook を用意して、対象ごとに次を実行します。古い URL は表示されません。未送信分も新しい宛先に届きます。到着を確認して古い Webhook を Slack 側で削除します。漏えいが疑われる場合は先に削除してください。

```sh
penelope-grant --agent iris deploy alpha --rotate-webhook
penelope-grant --agent iris notify-test alpha
```

開発者向けの `make test-node` は使い捨ての GitHub ホストランナー専用です。実際の sshd 設定とユーザーを変更するので、手元や運用中のホストでは実行しません。

### 6. 必要な場合だけ、発行の口を配る

先に API 側で、上の表に対応する身元、印の作成と対象名限定の取得・削除、対象の TokenRequest だけを許す発行役を用意します。Admission でも印の名前と空の中身、更新禁止、同名 Secret の UID への結び付け、8 時間の上限を強制してください。API の監査に Secret と TokenRequest の本文を残さず、sudo の入出力記録、シェルのトレース、端末の記録は切ります。

control plane で上の住人用の配布・接続確認を済ませ、**1 台ずつ**次を実行します。住人と同じ `/etc/ssh` のロック、差分確認、`sshd -t` と実効設定検査、管理用 SSH の再接続と失敗時の取り消しを使います。

```sh
penelope-grant --agent iris deploy-issuer alpha
```

`penelope-issuer` は sudo なし、転送・TTY なしで、ログインシェルは `/etc/ssh/penelope-grant/penelope-issuer/issuer` です。同じ CA でも principal は `kube-issuer:demo` だけを通します。Python 3.10 以降と、専用ユーザーが読める `/etc/kubernetes/pki/ca.crt`、設定 IP を SAN に持つ API 証明書が必要です。

初回と資格の交換時に、**各 control plane 上で**本人の管理用 SSH から次のように登録します。例の名前を置き換えてください。資格は署名する端末に持ち帰らず、パイプから直接専用ファイル（所有者だけ読み取り可）へ渡します。交換途中で失敗したら発行できないため再登録します。

```sh
set -o pipefail
program=/etc/ssh/penelope-grant/penelope-issuer/issuer
sudo -n kubectl --kubeconfig=/etc/kubernetes/admin.conf -n windows get secret issuer-token -o jsonpath='{.data.token}' |
  base64 -d | sudo -n "$program" install
sudo -n "$program" show
```

配送用に `deploy-issuer` は同じディレクトリに root 所有・0600 の `kubeconfig` を置きます。資格そのものは書かず、`tokenFile` で隣の `credential` を参照します。CA は既存の `/etc/kubernetes/pki/ca.crt` です。配送する場合は全台で再配布し、発行役には対象の受け取り用 Secret だけの get・patch を追加します。管理ユーザーが例のコマンドを sudo で実行できることも確認します。

取り次ぎが必要な場合も、先に各台で `deploy-issuer` を実行します。旧版からの再配布でも失効一覧と登録済みの資格は残ります。同じディレクトリの `relay-kubeconfig` は `tokenFile` で隣の `relay-credential` を参照します。どちらも root 所有・0600 で、発行役のユーザーには読ませません。配送と別の身元にし、対象 Pod の get と backend への exec だけを許し、命令を申請の list・show・respond に制限してください。Secret の読み書きは許しません。印の名前に `issuer-token` と `relay-token` は使えません。各台で上と同じく次のように登録・交換します。

```sh
sudo -n kubectl --kubeconfig=/etc/kubernetes/admin.conf -n windows get secret relay-token -o jsonpath='{.data.token}' |
  base64 -d | sudo -n "$program" install-relay
```

撤去は全ての印を閉じてから `penelope-grant --agent iris undeploy-issuer alpha`。発行・取り次ぎ両方の資格ファイルと kubeconfig を消し、失効一覧は残します。設定から対象・権限を外す前に旧設定で作業します。

**1 本の CA だけに漏洩の疑いがあるとき**は、健全な端末から、設定から外す前に次を実行します。

```sh
penelope-grant revoke --ca demo
```

`--ca` は署名用の指定とは違い、`revoke` の後に置きます。`--agent` や対象は指定しません。`--all` と違い、全住人の全 SSH 対象と全 control plane の発行の口で、指定した CA だけを失効させます。**ほかの CA で許可したセッションも切れますが、その証明書は失効せず、期限内は入り直せます。** その許可も閉じるには `revoke <id>` を実行してください。控えは、指定した CA で署名し、全対象で閉鎖を確認できた分だけを閉じた状態にします。

届かない台があっても、最後に全住人の全権限の印を閉じます。失敗したら台・権限ごとの結果を確認してください。発行の口が閉じていないと、印を消しても再発行されるおそれがあります。

失効後はその CA を設定から外し、全対象に `deploy`、全 control plane に `deploy-issuer` で配り直します。失効の行は残し、その CA は二度と使いません。

**CA 漏洩時**の `revoke --all` は住人のほか発行の口にも設定・配布済みの CA を失効登録し接続を切ります。SSH を渡す住人では対象省略時は全 control plane、指定時は該当する台だけです。未配布・到達不能・更新失敗は閉鎖未確認です。再配布でも失効は戻りません。CA 交換時は発行の口も配り直します。**CA の失効だけでは既発行の token は失効しません。** `revoke --all` は対象の指定にかかわらず、**全住人の全権限の印**も閉じます。kubectl 専用の住人を選んでも全 control plane の発行の口と全員の印を閉じますが、ノードの SSH は閉じていないため失敗で終わります。SSH を受ける住人を選んでも、ほかに SSH の住人がいれば、対象を絞った場合も失敗で終わります。最後の行で指定範囲がすべて閉じたか、閉じられない台・発行の口・印があるかを確認し、表示されたほかの住人の命令（例: `penelope-grant --agent coral revoke --all`）を続けて実行してください。各回の表示はその命令の範囲だけを示します。台ごとの結果とは別に各権限の結果を確認してください。発行役自体の漏洩なら発行用の ServiceAccount と資格の Secret を作り直し、渡した側の ServiceAccount も作り直します。

#### 発行役の呼び出し規約

標準出力は次の JSON 1 行だけです。期限は UTC の RFC 3339。失敗時は終了 4 以外に JSON はありません。値を画面に出す試し打ちはしないでください。

| 呼び出し | 終了と出力 |
| --- | --- |
| 証明書の critical option `force-command` に `issue iris repair 3600 mac-20260101-abcd` を指定（sshd から `-c` と命令 1 引数） | 0: `{"token":"…","expires":"…","token_id":"…"}`。API の実期限と JWT の jti。3: 既に印あり、発行なし |
| 本人の SSH から `sudo -n "$program" show` | 0: `[{"agent":"iris","permission":"repair","id":"mac-20260101-abcd","expires":"…"}]`。全登録組を個別に GET。空なら `[]`。期限は作成時の予定で実期限と数秒ずれることがあり、期限後も印は残る |
| 同じく `sudo -n "$program" revoke iris repair` | 0: `{"closed":true}`。削除（既に無くても続行）から 30 秒後に無いことを確認。4: 印あり、show の要素 1 件を返す。別の発行を消さずに止める |

命令は ASCII 空白 1 個で区切り、秒は 600〜28800（既定は呼び出し側で 3600）、ID は `[a-z0-9-]{1,40}`。2 は入力・整合性の拒否、1 は API などのエラー。シグナル終了、通信断、出力不正も結果不明です。発行は全体 20 秒、各 API 要求は 5 秒で打ち切り、再試行・別の台での再発行はしません。発行結果不明なら印を閉じてください。閉鎖は終了 0 と成功 JSON の両方が必要です。API の認証キャッシュには遅れがあり、即時の無効化は保証しません。

## ふだんの使い方

共通オプションは命令の**前**に置きます。住人が複数なら `--agent`（`--to` や印の ID で住人が決まる場合は不要）を指定します。

`grant` と `kube` は、設定の `cas` のうち、この OS で使える種類で、鍵または参照があり、隣の `.pub` が設定の公開鍵と一致する CA を探します。期限切れも候補に数えます。候補が 1 本なら自動で使います。複数なら表示された候補から `--ca ラベル` で選びます。指定した CA が使えなくても、別の CA には切り替えません。

```sh
penelope-grant --agent iris list
penelope-grant --agent iris --minutes 30 grant req-7
# 別の申請を断る場合
penelope-grant --agent iris deny req-8
```

`list` はどの住人を選んでも、まずこの端末で許可した全住人の閉じていない SSH の控えと取り消し命令を表示します。期限切れでも接続は残り得ます。申請先が応答しなくても控えは読めます。その後、SSH を受ける住人なら `ssh` と `kube` の保留中の申請と直近の履歴を並べます。どちらも `grant ID` で許し、`deny ID` で断ります。知らない種類はその行だけ更新を促します。

許可を重ねないよう、入力直前の表示を確認してください。SSH の許可ではほかの住人の SSH の控えと全員の kube の印（確認できなければ「分からない」）、kubectl の許可では全員の SSH の控えを示します。これらは警告であり、自動では断りません。別の端末で許可した SSH はその端末で確認してください。申請期限は作成から 24 時間です。SSH の申請では次のように表示されます（版と指紋は省略）。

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
  期間 2026-12-23T11:55:00+09:00 から 2026-12-23T12:30:00+09:00 まで（開始は 5 分前）
  鍵 SHA256:…
  送り元 192.0.2.1/32
  申請 120 分 → 許可 30 分

iris の説明（未確認）
  理由 "設定を戻す。5 分で直らなければ中止。"
  計画 "なし"  レビュー 未（自己申告）
署名する場合だけ申請 ID req-7 を入力:
```

1. 二つの版が確認したものか、上段の住人、CA、対象、送り元、期限、使い捨て鍵の指紋、警告、決まりを確認します。コンソールと違ったら止めます。下段の説明とレビューは住人の自己申告で、レビューは許可の条件ではありません。
2. 許すときだけ ID を入力し、Mac では Touch ID に応じます。Linux では続けて CA のパスフレーズを打ちます。やめるなら空で Enter。時間は申請以下の 10〜480 分、指定しなければ申請と 120 分の短い方です。開始だけ時計のずれを見込んで 5 分戻します。「渡した」が出れば応答を照合できました。
3. 断るときは `deny` で 1 行の理由を入力します。住人に渡るので秘密は書きません。CA は使いません。
4. 早く終わっても期限が来ても、次の手順で取り消します。期限切れだけで閉じたとはみなしません。

**Linux では `grant` も `kube` も、自分で始めた許可で、CA のラベルを確認し、非表示の問いが出てからだけ打ちます。** 先に打つと画面に出る恐れがあります。入力は毎回 `/dev/tty` からだけ読み、打ち間違えたら 3 回まで聞き直します。標準入力や `SSH_ASKPASS` は使いません。

### kubectl の権限を渡す・閉じる

発行の口を配り、届け先には空の Secret を用意して、該当キーを使う側だけにマウントします。管理用 SSH から設定の `kubectl` で Secret の GET・PATCH が必要です。`pod` を書く場合は Pod の annotation 更新も必要です。端末・sudo・API の記録に入出力や本文を残さないでください。端末に控えは残しません。

申請から渡す場合は、例の `iris` と `repair` のように設定にある組だけを許せます。印には申請 ID を使い、時間は申請どおりか `--minutes` で短くします（10 分以上）。未確認の説明と署名内容を分けて読み、許す場合だけ **ID ではなく権限名** を入力します。

```sh
penelope-grant --agent iris --minutes 30 grant req-9
penelope-grant --agent iris revoke req-9
```

「渡した」の後に、権限名・context・実際の期限を返します。token は端末のメモリーを通り、応答には入りません。通信断では同じ応答だけを再送します（直接なら 1 回、取り次ぎなら残りの台を一巡）。**応答が未確認のまま終わったり端末が落ちたりしたら、`grant` をやり直さず、`list` で印を確認し、`revoke ID` で閉じます。** 印の期限は目安なので、終了後に同じ応答は復元できません。閉じた後も申請が `pending` で期限内なら、同じ ID で `grant` し直せます。これは応答の再送ではなく、新しい発行です。

申請なしでも直接渡せます。この場合だけ ID の先頭は Mac なら `mac-`、ファイルの CA なら `file-` です。

```sh
penelope-grant kube repair --to iris --for 1h
penelope-grant --agent iris list
# 次のどちらか。ID は list に出たものを使う
penelope-grant revoke mac-20260101-abcd
penelope-grant revoke --kube repair --to iris
```

**同じ権限を二人に同時に渡さないでください。** もう一人に同じ権限の印があると、権限名を入力する行のすぐ上に、住人・期限・閉じるための `revoke` コマンドを表示します。期限切れで印だけが残っている場合も、その旨を知らせます。どちらも警告だけで、自動では断りません。交代時は先に閉じ、確認事項を済ませてから、例えば `penelope-grant kube repair --to jade --plane alpha` で渡します。

1. 直接渡すときの `--for` は既定 1 時間、`10m`〜`8h`（秒単位）。同じ住人・権限の印がなく、届け先に server-side dry run が通ることを先に確かめます。版、CA、住人、権限と説明、期限、発行先、届け先を確認し、許す場合だけ権限名を入力し、Mac では Touch ID に応じ、Linux では CA のパスフレーズを打ちます。使い捨て鍵の証明書は前後 5 分、発行の命令だけを許します。
2. 発行は `control_plane` の先頭だけです。直接渡すときだけ、末尾に `--plane 対象名` を付けて別の台を選べます。25 秒で接続を切り、別の台にも再発行しません。token は SSH の標準入力から Secret の該当キーだけに書きます。`pod` がなければ通知せず、反映まで最長 90 秒待ちます。通知失敗時も約 90 秒待ちます。「渡した」は印の ID が一致したという意味です。直接渡したら本人が住人に context と期限を伝えます。
3. `list` は 控えと申請の後に、どの住人を選んでも全員の印と期限を示します。kubectl 専用なら申請は取り寄せません。発行役が未配布などで印を確認できないときは、申請の結果は残し、窓の状態が分からないと示して非ゼロで終了します。期限切れでも印は残るので必ず閉じます。発行・書き込みが失敗や結果不明なら自動で閉鎖を試みます（既存の印で断られた場合は消しません）。中断や最後の確認失敗は渡ったものと扱い、再発行せず `list` と `revoke` で確認します。「渡している間に閉じられた」なら別の印がないかも見ます。
4. **閉鎖には CA もクリーンな checkout も不要です。** 発行役が印を消し、30 秒後にも無いと確かめたら「閉じた」と時刻が出ます。届け先が落ちていても閉じられます。掃除が残ったキーは次回上書きされます。最後に `after_close` の指示を確認します。既に開いた watch は続くことがあります。
5. 状態が分からない・閉じられない場合は管理用 SSH、ホスト鍵、sudo、発行役と API の状態を確認し、名指しで閉じます。別の発行の印が出たら、その ID と期限を確認してから判断します。届け先の 401 やファイルの有無は閉鎖の証明になりません。掃除と新しい発行が重なると新しいキーも消えうるので、複数の端末で操作を重ねないでください。

### SSH の許可を取り消す

```sh
penelope-grant --agent iris revoke req-7
# 緊急時。対象を省くと、この住人の設定にある全台
penelope-grant --agent iris revoke --all alpha
penelope-grant --agent iris revoke --all
```

署名した端末では控えを使い、申請先に接続しません。控えが無い場合は、`kube` の設定があればまず印を調べ、一致すればその印を閉じます。印がなければ `show` から SSH の公開鍵と対象名を取ります。印を確認できない場合も、その旨を示して SSH の申請を調べます（直接渡した `mac-`・`file-` の ID は除きます）。接続先は手元の設定で決めます。申請先にも届かなければ `--all` を使います。CA の秘密鍵は不要です。

ID 指定なら申請鍵、`--all` ならその住人のノード上と設定上の CA 全部を失効させます。どちらもその住人の**ほかの申請を含む全セッション**を切ります。失効一覧はノードで配布と同じロックを取り、読み足して原子的に置き換え、再読します。失効に reload は不要です。ログイン UID・プロセス・認証済み SSH と TCP を調べ、セッションを終了して再確認します。コンテナなどで UID の番号が一致するだけのプロセスは強制終了しません。残っている場合は PID を表示し、閉じられないものとして扱います。

配布した設定が変更されていても失効と切断を試し、差異を示して失敗で終わります。失効一覧のあるディレクトリの権限や一覧の形式が不正なら、一覧には書かずに切断を試します。**この場合は同じ証明書で入り直せる可能性があります。** 対象を隔離して設定を調べ、復旧後に再度取り消してください。

```text
  "開始した unit / timer（journal に残る範囲）"
  ...
  "現在の timer"
  ...
alpha: 閉じた
```

表示された unit と timer は自動停止しません。控えの開始時刻（なければ申請作成時刻、全停止では journal 全体）からの記録と現在の timer を本人が確認します。1 台でも `閉じられない` なら失敗です。全対象を確認できた控えだけが閉じた状態になります。

### 元に戻す・OS を入れ直す

まず開いた許可を取り消し、終了の通知を確認します。通知サービス・URL・未送信分も消えるためです。管理用 SSH を残して 1 台ずつ実行します。使わなくなった Webhook は Slack 側でも削除してください。

```sh
penelope-grant --agent iris undeploy alpha
```

対象名を確認すると新しい認証を止め、残るセッションを終了し、管理記録と合う専用ユーザー・空の HOME・sudo・sshd・公開鍵と principal を取り除きます。**失効一覧とその管理記録は残します**。再配布で失効済みの鍵が使えるようになるのを防ぐためです。

OS の入れ直しで失効一覧も失ったら、古い証明書が復活しないように新しい CA に交換するか、全端末の最後の署名から 8 時間以上待って全証明書の期限切れを確認します。侵害を疑う場合は必ず交換します。新しいホスト鍵を別経路で照合し、管理接続を復旧してから設定をレビュー・コミットし、配布と試験を最初から行います。

## 困ったとき

- **通知が来ない**: 新しい許可は出さず、`notify-test`、管理用 SSH での `systemctl is-active penelope-grant-notify-operator.service`、sshd の認証成功記録、DNS・HTTPS・チャンネルを確認します。URL は表示せず、不明なら交換します。通知が無いことは未接続の証拠にはなりません。
- **この端末に CA がありません**: 設定が 1 本でも、Mac は `~/.ssh/id_ecdsa_sk_rk_<label>`、Linux は `~/.config/penelope-grant/ca/<label>` とその `.pub` が両方必要です。`.pub` が読めること、公開鍵が 1 行だけで最初の 2 欄が `cas` の `public_key` と一致することを確認します。
- **署名できない**: `git status` と `git -C "$PENELOPE_GRANT_CONFIG" status`、ビルド時の版、設定の `grant.json` が追跡済みか、CA のラベルと公開鍵、時計、Mac では Touch ID を確認します。変更は確認してからコミットし直し、再ビルドします。Mac は SSH 越しには署名しません。期限が来たら別の端末を使います。どの端末も使えなければ本人が自分の SSH で作業します。
- **ファイルの鍵を開けない**: 本人所有・権限・暗号化・公開鍵・期限と、端末があることを確認します。忘れたら作り直します。鍵を開けなければ控えも発行もありません。申請鍵が設定の CA と同じなら、署名もその鍵の ID 指定の失効も断ります。
- **SSH の応答を返せたか分からない**: 署名前に、その端末の `~/.local/state/penelope-grant/` に「未確定」で記録し、証明書を検証して追記します。従来の直接接続で応答が確認できないときは同じ内容を一度だけ再送します。取り次ぎで台を移る場合は一巡だけです。なお不明なら **渡ったものとして扱い、控えを消さず、再署名しません**。`list` は通信に失敗しても未確定を表示します。署名を途中で取り消した場合も控えが残り得ます。
- **閉じられない**: その対象は開いたままと扱います。管理経路で隔離し、ホスト鍵・sudo・管理記録・失効一覧・logind・プロセスと接続を点検し、取り消しを再実行します。失効一覧を手で空にしないでください。
- **端末を失った／乗っ取りを疑う**: 対象を隔離し、健全な端末から、疑わしいのが 1 台の CA だけなら `revoke --ca ラベル`、それ以外は `revoke --all` を実行します。失効した CA の行は再配布でも解除しません。**再開は古い CA を設定から外し、新しい CA に交換してから**です。この道具に待ち時間だけで再信用する操作はありません。unit・timer・cron・コンテナ、コピーされた鍵や管理資格は失効だけでは戻りません。影響先の資格を更新し、必要ならノードを入れ直します。

## 鍵の作り直し

ファイルの CA は全端末に残り日数を表示し、期限切れでも `list`・`deny`・`revoke` は使えます。Mac の CA は `sc_auth list-ctk-identities -t ssh` の期限（作成から約 1 年）を確認します。残り 30 日未満は警告します。ほかの Mac の鍵や読めない形式は「期限不明」です。鍵のある Mac で直接確認してください。

1. 期限の前、または端末の入れ替え時に、新しい端末または同じ端末で別ラベルの鍵を作ります。
2. 古い鍵を残して新しい公開鍵を `cas` に加え、レビューとコミットを経て `deploy` で 1 台ずつ配ります。発行の口も `deploy-issuer` で配り直します。
3. `--ca` で新しい鍵を選んで 1 台に許可し、ログインと取り消しを確認します。古い証明書が全部切れた後、古い公開鍵を一覧から外してノードと発行の口に配り直し、端末から古い鍵とその `.pub` を削除します。紛失・侵害なら通常の移行ではなく上の緊急手順です。
4. **YubiKey の追加は準備中**です。タッチと PIN の両方を毎回求めることを確認してから別の CA として加える予定です。

設計の理由は [ADR-0001](docs/adr/0001-confirm-ssh-grants-locally.md) と [ADR-0002](docs/adr/0002-bind-signing-to-ca-key-type.md) にあります。
