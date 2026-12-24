# AOSPGenKeyBox (TEE & StrongBox Edition)

基于开源项目 [xprateek/AOSPGenKeyBox](https://github.com/xprateek/AOSPGenKeyBox) 修改的 **AOSP 格式自签名 Keybox 生成器**。

主要用于生成带 **`O=TEE`** 和 **`O=StrongBox`** 标签、符合现代解析规范且有效期充足的 **3 级签名 CA 证书链**，用来替代 2026 年 1 月 8 日已过期的旧版 AOSP 默认测试 Keybox。

---

## 适用场景：谁需要这个？谁不需要？

### ❌ 谁不需要（请勿使用）
- **官方或自签回锁（Yellow/Green 状态）的 Pixel 用户**：
  Pixel 设备在回锁状态下直接使用 Titan M/M2 安全芯片与 SoC TEE 内置的出厂硬件密钥/RKP 体系，硬件自身即可产生完整的认证链，**完全不需要也不应该使用本项目的软件 Keybox**。
- **需要通过 Google Play Integrity (Device/Strong) 强校验的用户**：
  自签证书链根节点不在 Google 官方硬件认证根信任库中，任何依赖 Google 根验真的服务端均无法通过。

### ✅ 谁需要
- **OhMyKeymint / TrickyStore / TEESimulator 等模块的使用者**：
  上述模块自带或内置的默认 AOSP 软件测试证书已于 **2026 年 1 月 8 日正式过期**。使用本项目生成的 Keybox 可以彻底解决证书过期导致的加载报错与失效问题。
- **需要区分 TEE 和 StrongBox 双级模拟的环境**：
  OhMyKeymint 支持通过 `keybox.xml` 和 `keybox_strongbox.xml` 分别接管 TEE 与 StrongBox。本工具可一次性生成标签严格对应的两套 Keybox，避免检测工具判定为 `unknown`。
- **类原生 ROM、GSI、模拟器、虚拟机及 Android Keystore 开发测试人员**：
  在无需 Google 硬件背书的前提下，需要一套结构完整、符合 X.509/KeyMint 规范、支持三级 CA 链向下签发的本地测试用 Keybox。

---

## 本项目能做什么 / 不能做什么

### ✅ 能做什么
- **完美解决 2026 年初 AOSP 测试 Keybox 过期问题**：新签发的证书有效期充足（Root 20 年 / Intermediate 15 年 / Signing CA 10 年），层级嵌套合理。
- **独立提供 TEE 与 StrongBox 专属签名 CA**：
  - `keybox.xml`：签名 CA 证书 Subject 带 `O=TEE`
  - `keybox_strongbox.xml`：签名 CA 证书 Subject 带 `O=StrongBox`
  - EC 与 RSA 两条链的 `O=` 标签保持一致，适配 OhMyKeymint 等工具的标签解析规则。
- **严格适配主流 Hook / 模拟框架的解析要求**：满足 OhMyKeymint、TrickyStoreOSS 和 TEESimulator 对 XML 格式、私钥编码（SEC1 / PKCS#1）、证书链数量及 CA 属性的限制。
- **支持一键本地生成或 GitHub Actions 自动构建**：方便随时生成专属的私有测试链，无需共用公开密钥。

### ❌ 不能做什么
- **不能绕过 Google Play Integrity 验证**。
- **不能替代真实硬件安全芯片**（依然属于软件模拟层面的自签测试链）。
- **Release 中的公开文件不具备私密性**：公开构建产物的私钥对全网可见，仅建议用于开发调试或通用兼容性适配；个人使用建议本地独立生成。

---

## 相比上游主库 (`xprateek/AOSPGenKeyBox`) 的改动

| 项目 | 上游主库 | 本仓库 |
| :--- | :--- | :--- |
| **生成版本与 Subject** | 仅单套，Subject 均为 `O=Android Open Source Project` | 一次性生成 **`O=TEE`（`keybox.xml`）** 和 **`O=StrongBox`（`keybox_strongbox.xml`）** 两套独立密钥链 |
| **证书属性与 X.509 层级** | 首张证书错设为 `CA:FALSE`、`clientAuth`，且 `pathlen` 不允许继续签发叶子证书 | 修正为标准 **3 级签名 CA 链**：`Signing CA (CA:TRUE, pathlen:0)` → `Intermediate (CA:TRUE, pathlen:1)` → `Root (CA:TRUE)` |
| **KeyDescription 扩展** | 错误写入 `1.3.6.1.4.1.11129.2.1.17`（且字段不符合 KeyMint 规范） | 从 CA 证书中剔除（该扩展应由 KeyMint TA 在运行时动态签发到 App 叶子证书），同时精简掉了无用的 `pyasn1` 依赖 |
| **XML 声明与数量一致性** | `chain1`/`chain2` 的 `<NumberOfCertificates>` 声明与实际塞入的 3 张证书冲突 | 严格统一为 `<NumberOfKeyboxes>1</NumberOfKeyboxes>` 与 `<NumberOfCertificates>3</NumberOfCertificates>`，并校验 XML 总大小不超过 64 KiB |
| **私钥格式兼容性** | OpenSSL 3.x 默认产出 PKCS#8，部分 `ecparam` 命令附带 `EC PARAMETERS` 杂质 | 强制 **EC 为纯 SEC1**（`BEGIN EC PRIVATE KEY`）、**RSA 为 PKCS#1**（`BEGIN RSA PRIVATE KEY`），严格适配模块底层解码器 |
| **有效期设计** | Intermediate 与 Signing CA 同为 10 年，易造成子证过期时间晚于父证 | 严格时间嵌套：Root（7300 天 / 20 年）≥ Intermediate（5475 天 / 15 年）≥ Signing CA（3650 天 / 10 年） |
| **构建逻辑与自检** | 依赖 Unix 命令（如 `cp`），CI 每天无意义刷版 | 全 Python 原生进程管理（`subprocess`）；移除每日轮换定时任务（避免导致模块中的 Keybox 摘要频繁变更）；生成后自动做完整 chain verify 自检 |

---

## Release 产物说明

每次 GitHub Actions 构建会发布以下文件：

- `keybox.xml` — TEE 版（签名 CA 带 `O=TEE`，直接放入 OhMyKeymint 目录作为默认 TEE 链）
- `keybox_strongbox.xml` — StrongBox 版（签名 CA 带 `O=StrongBox`，直接放入 OhMyKeymint 目录作为 StrongBox 链）
- `aosp-keyboxes-chain3.zip` — 完整归档包（包含拆分的 `.pem` 密钥证书、`openssl_aosp.cnf` 配置文件与自检日志 `generation.log`）

### 证书规范
- **证书层级**：3 级（最终应用端拿到的完整认证链为：`App Leaf → Signing CA → Intermediate CA → Root CA` 共 4 张证书）
- **EC 参数**：NIST P-256 (`prime256v1`)，SEC1 PEM 编码
- **RSA 参数**：2048-bit，PKCS#1 PEM 编码
- **签名算法**：SHA-256

---

## 使用方式

### 1. 配合相关模块使用
- **OhMyKeymint**：从 Release 下载 `keybox.xml` 与 `keybox_strongbox.xml`，放置于模块工作目录下（可实现 TEE 与 StrongBox 分离接管，避免提示 unknown）。
- **TrickyStore / TrickyStoreOSS / TEESimulator**：下载 `keybox.xml`（或根据需要重命名 `keybox_strongbox.xml`），覆盖各模块指定的默认软件 Keybox 路径即可。

### 2. 本地独立生成（推荐：拥有专属私钥）
环境要求：Python 3.8+、OpenSSL（已加入环境变量）、可选依赖 `lxml`。

```bash
pip install -r requirements.txt
python3 aosp_keybox_generator.py
```
运行后将在当前目录输出 `<时间戳>-aosp-chain3/` 文件夹，内含经过双重验证的 XML 与 PEM 证书。

### 3. 通过 GitHub Actions 生成
如需云端构建：
1. 将本仓库导入为你账号下的私有仓库（建议使用 **Import repository** 选择 Private）。
2. 在 **Actions → Generate and Release AOSP Keyboxes** 页面点击 **Run workflow** 手动触发构建。

---

## 免责声明与开源协议

- 本项目生成的所有内容均为**本地/开发适配用途的自签名测试证书**，不包含任何真实设备的泄露凭证或商业私钥。
- 本项目基于 [xprateek/AOSPGenKeyBox](https://github.com/xprateek/AOSPGenKeyBox) 修改，继承原项目的 **GPL-3.0** 协议开源，详见 [LICENSE](LICENSE)。
- 本项目仅依循 OhMyKeymint、TrickyStoreOSS 及 TEESimulator 公开文档所记录的格式规范，未包含任何第三方版权保护源码。