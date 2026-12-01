# Web Device Binding Demo

用 Vue 3、Vite、Express 和 SQLite 演示浏览器设备绑定。普通用户登录后先获得临时会话。只有通过管理审批、设备 Cookie 校验、私钥签名和指纹匹配，才能访问受保护接口。

## 启动

要求 Node.js 24+ 与 npm，或 Docker 和 Docker Compose。

```sh
npm ci
npm run dev:api  # 终端 1
npm run dev      # 终端 2
```

打开 `http://localhost:5173`。前端代理将 API 请求转发给 3000 端口。数据库与演示账号会自动初始化，默认数据文件为 `data/demo.sqlite`。

也可以运行单端口的构建产物。

```sh
npm run build
APP_ORIGIN=http://localhost:3000 npm start
```

使用容器时：

```sh
docker compose up --build
```

访问 `http://localhost:3000`。默认 Compose 配置将端口发布到宿主机回环地址，数据库保存在 `demo-data` 卷。 `docker compose down` 会保留该卷。

如果构建网络使用私有 CA，可通过 BuildKit 密钥挂载受信任的 PEM 文件。CA 仅在构建步骤中可用。

```sh
docker build --secret id=npm_ca,src=/path/to/trusted-ca.pem -t web-device-binding-demo .
docker compose -p web-device-binding up --no-build
```

外部部署需要在 HTTPS 反向代理后运行，并设置 `NODE_ENV=production` 和 `APP_ORIGIN=https://实际域名`。生产模式要求 HTTPS 来源并启用 Secure Cookie。反向代理应负责 TLS 终止，容器 HTTP 端口仅供本机代理使用。修改端口或域名时，`APP_ORIGIN` 必须与浏览器访问的来源一致。固定演示密码仅适用于隔离测试环境。

## 演示步骤

| 角色 | 账号 | 密码 |
| --- | --- | --- |
| 普通用户 | `demo` | `DemoPass123!` |
| 管理员 | `admin` | `AdminPass123!` |

1. 浏览器环境 A 登录普通用户。首次进入可绑定的账号页面时，浏览器生成 P-256 密钥并将不可导出的私钥以 `CryptoKey` 持久化到 IndexedDB。点击「提交绑定申请」并等待审批。
2. 使用独立浏览器配置文件登录管理员，点击「审批通过」。
3. 返回 A，刷新状态并点击「验证设备」，然后访问受保护 API。打开「指纹详情」查看服务端给出的匹配率、覆盖率和逐项结果。
4. 在另一个独立环境 B 登录同一个普通用户。B 没有原设备的 Cookie 和私钥，在「安全测试」中请求受保护 API 会收到 HTTP 403。
5. 在 A 的「安全测试」尝试导出私钥、重复提交刚完成的 Challenge，并查看拒绝结果。指纹模拟只在当前页面内计算。删除设备 Cookie 会撤销当前会话的设备权限。删除 IndexedDB 记录会退出当前会话。
6. 管理员可冻结、解冻或解除绑定。冻结和解绑使已有设备会话立即失效。解冻后需重新登录与验证。重新绑定需要重新申请和审批。

## 匹配策略

匹配率为相同特征的权重除以可比较特征的权重。覆盖率为可比较特征的权重除以所有配置权重。缺失任一侧的特征不参与比较。覆盖率先判定，低于 70% 时要求额外验证。否则，匹配率低于 65% 时拒绝，达到 65% 但低于 85% 时要求额外验证，达到 85% 时允许访问。阈值可分别通过 `FP_COVERAGE`、`FP_DENY` 和 `FP_ALLOW` 配置。额外验证只展示处理状态，Demo 未接入第二验证方式。

Challenge 有效期为 60 秒，绑定账号、设备、会话、用途和规范化指纹摘要。服务端原子消费 Challenge，并按 IEEE P1363 验证签名。注册流程同样要求签名，以证明持有私钥。设备 Cookie 是独立的随机凭据，服务端只存储其摘要。受保护 API 会检查当前会话、设备状态和 Cookie。指纹基准保留注册时的数据，验证和模拟均不会更新基准。

完整浏览器环境迁移可能同时带走可用密钥、Cookie 和会话。非导出属性只能限制通过 Web Crypto API 导出。浏览器指纹由客户端提供，可以被伪造，也可能随环境更新而变化。已签发的设备会话在有效期内可使用，API 不逐次要求私钥签名。设备私钥丢失后须由管理员解除绑定，再用新密钥重新申请。Demo 使用单个服务进程与 SQLite，并省略生产级防暴力登录、账号恢复及外部二次验证。

## 检查

```sh
npm run lint
npm run typecheck
npm test
npm run build
npx playwright install chromium  # 已有系统 Chromium 可跳过
npm run test:e2e
```

Playwright 启动构建后的应用和独立内存数据库。测试使用两个隔离的普通用户浏览器环境以及一个管理员环境。可用 `PLAYWRIGHT_CHROMIUM_EXECUTABLE` 指定 Chromium 路径。
