# 0002. 署名の条件は CA の公開鍵の種類で決め、ファイルの鍵は自分で開いて署名する

- Date: 2026-12-24
- Status: Accepted

## Context

住人にノードへの SSH と kubectl の権限を渡すとき、本人が確認した範囲を証明書にして署名する。CA はノードと kubectl の発行の口が信用する署名者である。Mac の CA は Secure Enclave の鍵で、署名には Mac の前で Touch ID に応じる必要がある。SSH で入って使う Linux の端末ではこの方法を使えない。

Linux で使えるファイルの鍵には、パスフレーズなしでも署名できるものがある。Mac と同じように外部の署名プログラムへファイルの場所だけを渡すと、こちらで検査した鍵と、実際に署名する鍵が同じとは限らない。設定も各端末で共有するため、署名できない種類の CA があっても取り消しは必要である。

## Decision

守るのは CA の秘密鍵と、住人に渡す SSH と kubectl の権限である。どちらの許可でも対象・権限・期限の上限は端末によって変えない。

1. 署名の条件を選ぶ設定は作らない。公開鍵の種類で決め、設定の書き間違いで Mac の CA を別の方法で使えないようにする。Secure Enclave の鍵は Mac で直接ログインして Touch ID で使う。専用のファイルの鍵は Linux の端末で使い、SSH 越しも許す。知らない種類は断る。
2. ファイルの鍵は、本人が許可の内容を確認した後、端末から毎回パスフレーズを受け取る。本人だけが読める暗号化済みの鍵を一度読み、その内容を自分で開き、設定の公開鍵と照合して一件だけ署名する。秘密を記録せず、別のプログラムにも預けない。SSH の控えは、打ち間違いを未確定の許可として残さないよう、鍵を開いた後、署名の前に作る。
3. 端末や鍵の条件を確認できない、ファイルの鍵の期限が不明または過ぎている、本人の確認から署名までに版が変わった場合は署名しない。別の CA でやり直さない。署名の方法によらず、確認した範囲と違う証明書は使わない。
4. 期限が過ぎても一覧・拒否・取り消しを妨げない。すべての署名端末が読み取れる種類だけを設定に入れる。申請の鍵を失効させたつもりで CA を失効させないよう、CA と同じ鍵への許可も、その申請単位での失効も断る。

### 本 ADR で決定しないこと

- 各 CA の登録と許可の対象（非公開の設定を管理する本人が決める）。
- 鍵の作成と交換の手順（運用手順書を管理する本リポジトリの保守者が決める）。

## Consequences

Mac が手元になくても、本人が Linux の端末で許可できる。一方で、ファイルを写されるとパスフレーズを繰り返し試される。端末を乗っ取られれば入力や発行された token を読まれ得る。鍵とパスフレーズを両方取られた場合、署名する側の期限では止められず、CA を外すか失効させる必要がある。この危険と、端末ごとの鍵の交換・控えの確認を引き受ける。

## Alternatives Considered

- ファイルの鍵も外部プログラムに署名させる方法では、検査後のファイルの差し替えを防ぎ、本人の端末以外からのパスフレーズ入力を塞ぐ必要がある。
- 鍵を ssh-agent に預けると、同じユーザーの別のプログラムも、本人がパスフレーズを打ち直さずに署名を頼める。

## Related ADRs

- Related: [ADR-0001 SSH の許可は本人の端末で範囲を組み立てて確認し、結果不明なら許可済みと扱う](0001-confirm-ssh-grants-locally.md)

## References

いずれも 2026-12-24 確認。

- `b0ead98` の `cmd/penelope-grant/main.go` の `run`、`internal/cert/cert.go` の `Keygen.Sign`、`internal/cert/openssh_test.go` の `TestOpenSSHSignsExactlyReviewedScope`。
- `golang.org/x/crypto` v0.62.0 の `ssh/keys.go` の `ParseRawPrivateKeyWithPassphrase`・`passphraseProtectedOpenSSHKey` と `ssh/certs.go` の `Certificate.SignCert`。
- `internal/grant/grant.go` と `internal/kube/kube.go` の `Session.Grant`、`internal/node/node.go` の `Session.lookup`・`Session.Run`、`internal/cert/file_linux.go` の `FileCA.Unlock`。
- [README「端末ごとに署名する鍵を作る」「鍵の作り直し」](../../README.md)。
