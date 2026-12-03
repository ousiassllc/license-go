# license-go

Ousiass ライセンス基盤の Go SDK。モジュール `github.com/ousiassllc/license-go`、パッケージ名 `license`。MIT。

SDK が行うのは次の 4 つだけです。

1. `activate`・`validate`・`deactivate` の API に POST する
2. 署名つきリース（Ed25519）をローカルに保存して検証する
3. 7 日のオフライン猶予（リースの期限）を判定する
4. 更新の確認・ダウンロード・サイズ/SHA-256/署名の検証・適用報告

含まないもの: Customer Portal の URL 取得、定期実行（`Check` は起動時と 24 時間ごと、`CheckUpdate` は 6 時間ごとに製品が呼ぶ）、UI、更新ファイルの入れ替えと再起動。UI・goroutine・グローバル状態は持ちません。

外部依存は [`machineid`](https://github.com/denisbrodbeck/machineid) だけです。

## 使い方

```go
c, err := license.New(license.Config{
    Product:    "nefos-video",                   // 製品スラッグ（フルセットのキーでもこの製品の ID）
    BaseURL:    "https://license.ousiass.com",
    AppVersion: "1.4.0",                         // 更新を使うなら必須（X.Y.Z）
})

st, err := c.Activate(ctx, key) // キー入力。成功時にキーとリースを保存
st, err = c.Check(ctx)          // 起動時と 24 時間ごと。通信できなければ保存済みリースで判定
st = c.State()                  // 通信なし

up, err := c.CheckUpdate(ctx, license.TriggerStartup)
if up.Available {
    path, err := c.DownloadUpdate(ctx, *up.Latest, dir) // 検証済みのファイルのパス
    // 入れ替えと再起動は製品側
}
```

エラーは `errors.Is` / `errors.As` で判定します: `ErrInvalidKey`、`ErrInactive`（`*InactiveError` が `Reason` を持つ）、`ErrNotActivated`、`*DeviceLimitError`（`Devices`）、`ErrUpdateVerify`。通信失敗・5xx・429 は `Activate` ではエラー、`Check` ではエラーにせず保存済みリースで `State` を返します。

## 公開鍵（本番の値は未投入）

- `keys.go`（リース用）と `update_keys.go`（更新用。`kid` → `{product, key}`）の表は、**このリポジトリでは空**です。本番の値は運営者が差し込みます。値はここでは作っていません。
- 表が空のままだと、`Config.PublicKeys` を渡さない限り `New` はエラーを返します（鍵なしで検証を通すことはありません）。staging の鍵は埋め込まず、`Config.PublicKeys` と `Config.UpdatePublicKeys` で渡します。
- SDK は `Config.Product` と違う製品の更新用 `kid` を検証に使いません。

## 保存

キーとリースは `os.UserConfigDir()/ousiass/<Product>/license.json`（`Config.StorePath` で変更可）に、パーミッション 0600 で、一時ファイル + rename により原子的に書きます。OS キーチェーンは使いません。

`device_id` は `machineid.ProtectedID("ousiass")` です（製品名は足さないので、同じ端末では全製品で同じ値）。取得できない環境では、乱数の ID を `os.UserConfigDir()/ousiass/device_id`（0600）に 1 つだけ作って使います。

## 仮決の値

次は仕様上まだ仮決で、このリポジトリでも仮決のまま実装しています。

- D-13: 定期の `validate` は起動時 + 24 時間ごと（SDK は呼ぶだけで、周期は製品側）
- D-04: オフライン猶予は初期 7 日（リースの `exp`。サーバーが決める）
- D-10: キー・リースは 0600 のファイルに保存

## 開発

```
go vet ./...
go test ./...
```

テストの鍵はテスト内で作る使い捨てのもののみで、本物の鍵・トークン・シークレットは含みません。
