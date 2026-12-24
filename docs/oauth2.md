# 接入认证中心（OAuth2 / OIDC）

在轻舟管理后台的「系统设置」中打开「OAuth2 / OIDC」。已有账号可绑定外部身份。新用户首次登录时能否开户，取决于自动注册开关、本站注册模式和部署方指定的可信 Issuer。

## 配置认证中心

在认证中心创建 Web/OIDC 应用。以下以 Authentik 为例，域名、端口和应用标识请替换为实际值。

1. 选择[每个提供方使用独立 Issuer](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/#issuer-mode)，应用标识示例为 `qingzhou`。将应用访问策略绑定到获授权的用户组，确认组外用户无法取得授权码。轻舟不读取或同步组成员关系。
2. 使用机密客户端、Authorization Code、`client_secret_basic`、PKCE S256 和 RS256 签名。保存 Client ID 和 Client Secret。精确登记回调地址 `https://panel.example.com:10443/api/auth/oauth2/callback`，不要追加查询参数、片段或尾斜杠。
3. 配置 `openid profile email` 作用域。轻舟不请求离线访问或刷新令牌。核对 UserInfo 中的 `sub` 与 ID Token 一致，并检查 `email`、布尔值 `email_verified` 和可选的 `preferred_username`。
4. 仅信任能如实签发**当前邮箱**验证状态的提供方。邮箱变更后应重新核验，不能仅凭邮箱有值就将 `email_verified` 固定为真。参见 [Authentik 邮箱验证说明](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/verify-email-address/)。

轻舟通过标准 OIDC Discovery 读取授权、令牌、JWKS 和 UserInfo 端点。两端使用有效证书的公开 HTTPS 地址，全部认证端点与 Issuer 同源。私网、回环、跨源端点和 HTTP 地址不受支持。

## 配置轻舟

将发现文档中的 `issuer` 原样填入「Issuer URL」。例如，发现文档位于 `https://sso.example.com:10443/application/o/qingzhou/.well-known/openid-configuration` 时，先核对文档返回的值，示例为 `https://sso.example.com:10443/application/o/qingzhou/`。填写显示名称、Client ID、Client Secret 和已登记的回调地址。

点击「测试连通」可检查发现文档、端点及 PKCE S256 支持。启用并保存后，从登录页完成一次完整授权，才能验证客户端密钥和回调登记。密钥保存后显示 `***`，保留该值即可沿用原密钥。主动清空会切换为公共客户端，使用 `none`。更改 OIDC 配置后须重新发起尚未完成的登录。

### 关闭本地注册，允许可信来源开户

**本站注册模式和 OAuth2 配置需要分别保存。**「保存 OAuth2」不会保存本站注册模式。如果本站仍在开放注册，开启自动注册后，即使 Issuer 与部署变量不匹配也能开户。

1. 在「站点与注册」中将「注册模式」设为「关闭注册」，保持「注册需邮箱验证」开启。点击「保存设置」，确认保存成功后再切换分类。
2. 进入「OAuth2 登录」，填写并核对上面的提供方配置。打开「启用 OAuth2 / OIDC 单点登录」和「允许 OAuth2 自动注册」，点击「保存 OAuth2」。
3. 在面板进程环境中设置 `QZ_OIDC_SIGNUP_ISSUER`。Compose 示例见下方。使用服务环境文件时，通过 `QZ_OIDC_SIGNUP_ISSUER=https://sso.example.com:10443/application/o/qingzhou/` 设置。
4. 重启面板进程。使用 Compose 时要重建面板容器，使容器取得新的环境变量。
5. 确认 `GET /api/config` 返回的 `data.register_mode` 为 `closed`，本地注册请求 `POST /api/auth/register` 返回 HTTP 403。分别用获授权和未获授权的测试账号登录，核对前者创建了一个普通账号，后者未获授权且没有创建账号。

```yaml
# 放在轻舟服务的 environment 下，按需取消注释
# QZ_OIDC_SIGNUP_ISSUER: "https://sso.example.com:10443/application/o/qingzhou/"
```

该变量仅在启动时读取。只接受单个完整 HTTPS Issuer，去除首尾空白后与面板配置逐字比较，路径、端口、大小写和尾斜杠都必须一致。域名相同或路径前缀相同均不足以匹配。未设置、全空白、无效地址、列表或通配符都不会开启额外权限。管理端和登录请求无法设置这项信任。

## 账号规则

OIDC 登录须已启用且授权验证通过。下表适用于未绑定的新身份，且邮箱符合本站要求。**自动注册默认关闭**，关闭时所有模式均拒绝 OIDC 新开户。

| 本站注册模式 | 开启自动注册，Issuer 精确匹配 | 开启自动注册，未配置或不匹配 | 本地密码注册 |
| --- | --- | --- | --- |
| 关闭（`closed`） | 允许开户 | 拒绝开户 | 关闭 |
| 邀请码（`code`） | 允许开户，不消耗邀请码 | 拒绝开户 | 仍需有效邀请码 |
| 开放（`open`） | 允许开户 | 允许开户 | 开放 |

- **邮箱验证**开启时，首次开户需要 UserInfo 返回邮箱且 `email_verified` 为真。关闭注册和邀请码模式下，可信开户还会检查邮箱格式和域名标签，拒绝含空白字符的地址。有效且已验证的邮箱按小写保存，与本地注册和密码找回保持一致。
- 关闭邮箱验证时，可信来源仍可开户。若邮箱缺失、格式错误或未经验证，轻舟不保存该邮箱，也不将其标为已验证。开放注册模式沿用原有邮箱规则。已有绑定再次登录时不会改写本地邮箱。
- **已有账号**请先用原账号登录，在账户设置中输入当前轻舟密码并授权绑定。轻舟通过精确的 `(issuer, sub)` 识别身份，不覆盖其他绑定，不按同名或邮箱合并账号，也不采纳外部管理员角色。停用账号不能登录。
- **新账号**使用 `oauth_` 加随机标识作为登录名，角色为普通用户，无需设置轻舟密码。需要本地密码时，可在邮件服务已配置的站点通过已验证邮箱找回密码，或联系管理员。
- 仅在可信 Issuer 匹配且新建账号时，轻舟用 `preferred_username` 初始化**管理员备注**。去除首尾空白后保留前 200 个 Unicode 码点。字段缺失、空白或类型异常时跳过。管理员可在用户列表按备注搜索。后续登录、上游改名或显式绑定不会覆盖或回填备注。备注不出现在用户资料、订阅或节点配置中。
- 首次积分和额度沿用本站配置。若要**手动分配套餐**，可将 `default_traffic` 和 `signup_bonus_points` 均设为 0，并且不配置免费节点组。用户首次登录后订阅没有可用节点，管理员可按备注找到账号并分配套餐。

## 升级与回滚

旧版本保存时删除的尾斜杠无法自动恢复。升级后对照发现文档的 `issuer` 重新填写并保存。**已有绑定的站点应先核对绑定所用的 Issuer**，更改后原身份可能无法匹配。不要批量改写绑定或按邮箱重新关联。本功能无需数据库迁移。备份与恢复仍须保留一致的 `QZ_SECRET_KEY`。

- 要立即停止 OIDC 新开户，关闭「允许 OAuth2 自动注册」。已绑定且启用的账号仍可通过 OIDC 登录。
- 要撤销额外权限，移除 `QZ_OIDC_SIGNUP_ISSUER` 并重启面板进程，Compose 部署须重建容器。此时恢复本站注册规则。若仍要禁止新开户，保持本地注册关闭。开放模式下只要自动注册开启，仍可通过 OIDC 首次开户。
- 关闭「启用 OAuth2 / OIDC 单点登录」会停止后续 OIDC 登录。本地管理员仍可用密码登录。已有绑定和轻舟会话按原规则处理。
- 在 Authentik 撤销组权限可阻止后续授权。若需立即终止现有轻舟会话或撤销订阅，请在轻舟侧另行处理。

## 故障处理

| 现象 | 核对项 |
| --- | --- |
| 测试连通失败 | 检查公开 HTTPS、发现文档中的 Issuer 原文、同源端点及 PKCE S256。确认没有把发现文档地址填入 Issuer 字段。 |
| 认证中心验证失败（`provider`） | 核对 Client ID、密钥、回调地址、系统时钟、签名密钥、ID Token 的 `iss` 和 UserInfo 的 `sub`。错误页不会展示令牌或原始上游错误。 |
| 尚未绑定（`registration`） | 核对自动注册、注册模式、运行中面板的环境变量、Issuer 末尾斜杠及邮箱验证状态。 |
| 邮箱冲突（`email_exists`） | 先登录持有该邮箱的原账号，再显式绑定认证中心。 |
| 登录请求失效（`state`） | 每次流程有独立的浏览器校验 Cookie，状态有效期 10 分钟且只能使用一次。请从同一 HTTPS 主机重新发起登录，允许 Cookie，不要重用回调链接。 |

实现依据见 [go-oidc 文档](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc) 和 [OAuth 2.0 安全最佳实践 RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)。
