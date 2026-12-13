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
    Product:          "nefos-video",                 // 製品スラッグ（フルセットのキーでもこの製品の ID）
    BaseURL:          "https://license.ousiass.com",
    AppVersion:       "1.4.0",                       // 更新を使うなら必須（X.Y.Z）
    UpdatePublicKeys: updateKeys,                    // AppVersion が X.Y.Z なら必須。この製品・この環境の更新用の公開鍵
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

## SDK を使わない場合

製品は SDK を使わず、API へ直接 POST してもかまいません（SDK に依存しない AGPL 製品など）。API 契約・リースの形式・更新ファイルの署名の形式は、サービス側の API 仕様に完結して書かれています。直接 POST する製品は、オフライン猶予を使うならリースの保存と署名検証、更新ファイルの署名検証、`device_id` の生成を自前で実装します。Customer Portal の URL は `POST /v1/licenses/portal` へ直接 POST します（SDK には含みません）。

## Wails からの利用

SDK は UI・goroutine・グローバル状態を持たないので、製品側で薄いバインディングを書きます。`State` は JSON タグ付きの値型で、TypeScript バインディングにそのまま出ます。

```go
// 製品側（例）。Wails にバインドする構造体
type LicenseService struct {
    c   *license.Client
    ctx context.Context
}

func (s *LicenseService) Activate(key string) (license.State, error) { return s.c.Activate(s.ctx, key) }
func (s *LicenseService) Check() (license.State, error)              { return s.c.Check(s.ctx) }
func (s *LicenseService) State() license.State                       { return s.c.State() }
```

製品側が起動時に `Check` を呼び、以後 24 時間ごとに再実行します（D-13。スケジューラーは SDK に含みません）。

更新は、起動時に `CheckUpdate(ctx, license.TriggerStartup)`、ユーザーの「更新を確認」で `TriggerManual`、6 時間ごとに `TriggerPeriodic` で呼びます。新しい版があればリリースノートを見せ、同意されたら `DownloadUpdate` → 製品の入れ替え処理 → 再起動です。

```go
func (s *LicenseService) CheckUpdate(trigger string) (license.UpdateCheck, error) {
    return s.c.CheckUpdate(s.ctx, license.UpdateTrigger(trigger))
}

// 見送り
_ = s.c.ReportUpdate(ctx, nowVersion, up.Latest.Version, license.UpdateSkipped, "")

// 同意 → ダウンロード（検証に失敗すると verify_failed が自動で報告される）
path, err := s.c.DownloadUpdate(ctx, *up.Latest, dir)
// 製品は入れ替えの前に、前の版と入れようとした版を設定ファイルに覚えておく。
// 入れ替えに失敗したら:
_ = s.c.ReportUpdate(ctx, prevVersion, newVersion, license.UpdateInstallFailed, err.Error())
// 新しい版で起動したあと:
_ = s.c.ReportUpdate(ctx, prevVersion, nowVersion, license.UpdateInstalled, "")
```

更新 API の失敗は「今は更新なし」として扱い、アプリの利用は止めません（リースの扱いは `validate` だけが決めます）。

## 公開鍵

- リース用: `keys.go` の表に本番の公開鍵（kid `lic-production-1`）が入っています。`Config.PublicKeys` を渡さなければ、この鍵でリースを検証します。`Config.PublicKeys` を渡すと埋め込みの鍵は使われません（空の表を渡すと `New` はエラーを返します）。staging の鍵は埋め込まず、`Config.PublicKeys` で渡します。
- 更新用: SDK には**埋め込みません**。製品が自分の公開鍵を `Config.UpdatePublicKeys`（`kid` → 32 バイトの Ed25519 公開鍵）で渡します。鍵は製品ごと・環境（staging・production）ごとに別です。
- `AppVersion` が `X.Y.Z`（更新を使う）なのに `UpdatePublicKeys` が 0 本なら、`New` はエラーを返します（ダウンロードしてから署名の検証で必ず落ちる設定を、起動時に見つけるため）。`AppVersion` が空や `dev` など `X.Y.Z` でない製品（更新を使わない。`CheckUpdate` はサーバーを呼ばない）は渡さなくてかまいません。
- 渡した鍵はすべて `Config.Product` の鍵として扱い、ほかの製品の `kid` は検証に使いません。
- 鍵を替えるときは、新旧の公開鍵を両方渡した版を先に配り、行き渡ってから CI の署名を新しい鍵に切り替えます。
- staging と production で渡す鍵をどう切り替えるかは製品側の書き方です（決まった書き方はまだありません）。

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
