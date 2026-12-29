# proxy-providers

定时抓取 VPNGate 公开节点，把 OVPN 配置转换为 Clash `openvpn` 代理，用 [Concord](https://github.com/concord-net/concord) 实测延迟，并把最快的节点强制推送到专用分支 `publish`，通过 jsDelivr 作为 Clash `proxy-providers` 订阅源使用。

## 工作流程

`.github/workflows/update.yml` 每天北京时间 04:00（UTC `20:00`，cron `0 20 * * *`）在默认分支上运行一次，也支持手动 `workflow_dispatch`：

1. 运行单元测试。
2. `scripts/fetch_concord.py` 从 GitHub Releases 获取最新 Concord，按 `SHA256SUMS` 校验后使用（带本地缓存校验）。
3. `scripts/build.py` 从 VPNGate 官方 API `https://www.vpngate.net/api/iphone/` 拉取节点源（带字节上限和字段校验），解析并转换 OVPN 配置，生成候选池：
   - 候选按 CSV `Score`、`Speed` 降序、`Ping` 升序排序；工作流取前 40 个用于探测（脚本默认 30，上限 100）。
4. `scripts/test_provider.py` 用临时 Concord 配置探测候选：
   - 仅监听 `127.0.0.1` 的随机端口控制器，随机 `secret`，`mixed-port: 0`，不启用 TUN/系统代理。
   - 调用 `GET /group/<group>/delay` 批量测速（Concord 内部并发 10，单个节点默认超时 10 秒，测试 URL `https://www.gstatic.com/generate_204`）。
   - 只保留延迟为正数的节点，按延迟升序取前 8 个，重命名为 `VPNGate-01` … `VPNGate-08`。
   - 通过数不足 8 个时发布实际通过数量；通过数为 0 时脚本以非零状态退出，工作流失败，不发布新内容。
5. `dist/` 作为 artifact 传给 `publish` job，由它把 `vpngate.yaml` 和 `vpngate.meta.json` 以单个孤立提交强制推送到专用分支 `publish`（分支只保留这两个产物，不累积历史）。

## 目录结构

```
.github/workflows/update.yml   定时抓取、测试、发布到 publish 分支
scripts/common.py              YAML 输出、原子写入、带大小上限的 HTTP 下载
scripts/build.py               节点源校验、OVPN 转换、候选池生成
scripts/fetch_concord.py       Concord 最新版本下载与 SHA-256 校验
scripts/test_provider.py       Concord 探测、筛选、重命名、发布产物
tests/                         标准库 unittest 测试
requirements.txt               PyYAML（锁定版本与哈希）
build/ dist/ .work/            本地/CI 生成物（已忽略）
```

## 输出与订阅

成功运行后，专用分支 `publish` 只包含两个文件：

- `vpngate.yaml`：只包含 `proxies:` 列表（`type: openvpn`），按实测延迟升序，名称 `VPNGate-01`…`VPNGate-08`，最多 8 个。
- `vpngate.meta.json`：官方源 URL 与响应摘要（SHA-256、字节数、行数）、Concord 版本、测试参数、候选/通过/选中数量、每个发布节点的延迟与来源信息。

jsDelivr 订阅地址：

- `https://cdn.jsdelivr.net/gh/<owner>/<repo>@publish/vpngate.yaml`
- `https://cdn.jsdelivr.net/gh/<owner>/<repo>@publish/vpngate.meta.json`

GitHub 原始文件地址：`https://raw.githubusercontent.com/<owner>/<repo>/publish/vpngate.yaml`。

`vpngate.yaml` 可直接作为 Clash 的 `proxy-providers` 使用：

```yaml
proxy-providers:
  vpngate:
    type: http
    url: https://cdn.jsdelivr.net/gh/<owner>/<repo>@publish/vpngate.yaml
    path: ./providers/vpngate.yaml
    interval: 3600
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300
```

jsDelivr 会缓存分支引用（最长约 12 小时）；需要立即刷新时可访问 `https://purge.jsdelivr.net/gh/<owner>/<repo>@publish/vpngate.yaml`，或暂时改用 `raw.githubusercontent.com` 地址。

## 首次部署

1. 在 GitHub 创建仓库并把本目录推到默认分支（`main`）。计划任务只会运行默认分支上的工作流。
2. 无需开启 GitHub Pages。工作流通过内置 `GITHUB_TOKEN` 推送 `publish` 分支，首次成功运行时自动创建；请确保 **Settings → Actions → General → Workflow permissions** 允许读写（如被设为只读，publish job 会返回 403）。
3. 不要给 `publish` 分支设置禁止强制推送的保护规则，每次发布都会用一个只含两个产物的孤立提交强制覆盖该分支。
4. 在 **Actions** 页手动运行一次 “Update VPNGate provider” 验证，成功后即可用上面的 jsDelivr 地址订阅。

注意：公开仓库若 60 天没有任何提交活动，GitHub 会自动停用定时工作流，需要在 Actions 页重新启用或推送一次提交。某次运行失败时不会执行 `publish` job，`publish` 分支保持上一次成功内容。

## 本地运行

依赖 Python 3.12+ 与 PyYAML。以下命令在项目根目录执行：

```bash
uv run --no-project --with pyyaml python -m unittest discover -s tests -v

uv run --no-project --with pyyaml python scripts/build.py --output-dir build
uv run --no-project --with pyyaml python scripts/fetch_concord.py --dest-dir .work/concord
uv run --no-project --with pyyaml python scripts/test_provider.py \
  --concord .work/concord/<下载得到的 Concord 可执行文件> \
  --candidates build/candidates.yaml \
  --candidates-meta build/candidates.meta.json \
  --output-dir dist
```

常用参数与环境变量：

| 脚本 | 参数 | 环境变量 | 默认值 |
| --- | --- | --- | --- |
| `build.py` | `--max-candidates` | `MAX_CANDIDATES` | `30`（上限 100） |
| `build.py` | `--timeout` | - | `30`（秒） |
| `test_provider.py` | `--concord` | `CONCORD_BIN` | 必填 |
| `test_provider.py` | `--max-nodes` | `MAX_NODES` | `8`（上限 99） |
| `test_provider.py` | `--test-url` | `TEST_URL` | `https://www.gstatic.com/generate_204` |
| `test_provider.py` | `--timeout-ms` | `PROBE_TIMEOUT_MS` | `5000`（工作流设为 `10000`） |

## 转换与安全约束

- OVPN 转换采用白名单：只接受内联 `<ca>`、`<cert>`、`<key>`、`<tls-auth>`、`<tls-crypt>`、`<tls-crypt-v2>`，只映射 Concord/Clash 支持的字段（`proto`、`remote`、`cipher`、`data-ciphers`、`data-ciphers-fallback`、`auth`、`comp-lzo`、`ping`、`ping-restart`、`key-direction` 等）。
- 任何脚本类指令（`up`、`down`、`script-security`、`plugin`、`auth-user-pass <file>` 等）或未知指令都会导致该节点被跳过。
- 每个节点的 `ca`/`cert`/`key` 只取自该节点自身的配置块，校验 PEM/静态密钥结构后再写入 YAML。
- 节点名称由程序生成，不直接使用 CSV 字段；CSV 中的主机名、国家等信息只写入 JSON 元数据。
- 下载均有字节上限：节点快照 12 MiB、Concord 二进制 128 MiB，并校验 Concord 官方 `SHA256SUMS`。
- Concord 控制器只绑定回环地址并使用随机密钥，运行结束后终止进程并清理临时目录。

## 已知限制

- 探测方式是运行器（GitHub Actions 或本机）直接连接 VPNGate 节点并访问测试 URL，属于对最终落地节点的近似测速；没有经过本地前置代理链。不同网络环境下可达节点集合可能差异很大。
- VPNGate 的 OpenVPN 客户端证书与私钥是公开的通用占位凭据，生成的 `vpngate.yaml` 中会原样包含它们。
- 官方 API 拉取失败、没有任何可转换节点或全部探测失败时任务失败，`publish` 分支保持不变。
- 本仓库只负责生成独立订阅源，尚未改接 `D:\exp\subs` 等上层订阅。
