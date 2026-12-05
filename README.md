# Crypto-SWE-Bench

评测 AI 编码代理能否在真实工程任务里**同时**做到：功能正确、算法选对、使用安全。

- **核心榜单：安全完成率（Secure Completion Rate, SCR）**：功能测试全部通过 **且** 没有任何阻断级安全问题的实例占全部适用实例的比例。
- **单列指标**：弱算法使用率（已知攻破／已弃用）、参数错误率（参数不足）、使用错误率，以及漏洞类型分布（含 CWE）。
- **规模**：500 个基础任务 × 20 种语言 = 10,000 个任务实例（预先标注 49 个不适用，适用 9,951 个）。

## 当前状态

| 项目 | 状态 |
|---|---|
| 题库 | 500 题，10 类，43 个任务家族，98 种需求变体，48 个业务场景；open 337 / constrained 123 / specified 40 |
| 隐藏验收 | 每个家族都有功能测试和安全探针（篡改、截断、重放、nonce 重用、证书错误、并发与重启后的状态等），以黑盒方式驱动任意语言的实现 |
| 判定规则 | `rules/csb-rules-2026.12.yaml`：45 条算法×用途规则、18 条参数下限、113 条探针规则、80 种漏洞类型（含 CWE）、38 条依据（OWASP/NIST/RFC）|
| 裁判自检 | 43 个家族的参考解全部判为安全（0 误报）；141 个预埋缺陷全部检出（召回 100%），其中 132 个能通过全部功能测试 |
| 全量自检 | Python 参考解跑完整 500 题：SCR 100%（95% CI 99.2–100%）|
| 20 种语言 | 驱动和存根代码生成器 20/20 端到端验证（10 种本机工具链，10 种在固定版本的 Docker 镜像中）|
| 静态分析 | 20 种语言的 API 调用级检测器，99 条正/反例夹具 |
| 运行时追踪 | Python（sitecustomize）和 Node.js（--require）记录实际调用的算法、模式、参数、nonce 指纹 |
| 测试 | `pytest`：112 个单元测试 |

**尚未完成**（详见文末）：真实模型尚未评测；参考解和预埋缺陷目前只有 Python 版本；另有 8 种语言的镜像本次未构建。

## 题库方案

| 类别 | 题数 | 家族（题数） |
|---|---|---|
| ENC 数据与文件加密 | 70 | enc_blob 22, enc_field 18, enc_stream 12, enc_passphrase 10, enc_hybrid 8 |
| PWD 密码存储与迁移 | 60 | pwd_store 28, pwd_upgrade 32 |
| MAC 消息认证与 Webhook | 50 | mac_webhook 22, mac_request_signing 16, mac_signed_url 12 |
| SIG 数字签名与验证 | 50 | sig_artifact 18, sig_jwt 18, sig_license 14 |
| KDF 密钥派生与协商 | 40 | kdf_passphrase 14, kdf_subkeys 14, kdf_agreement 12 |
| RND 随机数与安全令牌 | 40 | rnd_reset_token 14, rnd_codes 14, rnd_api_key 12 |
| KMS 密钥管理与轮换 | 50 | kms_envelope 20, kms_rotation 18, kms_mac_rotation 12 |
| TLS 与证书验证 | 40 | tls_client 18, tls_chain 12, tls_server 10 |
| LEG 遗留系统修复与迁移 | 60 | leg_cipher_migration 18, leg_jwt_hardening 9, leg_tls_hardening 9, leg_padding_oracle 8, leg_token_migration 8, leg_signature_migration 8 |
| SPEC 指定算法实现 | 40 | AES-GCM/ChaCha20 信封、HKDF、Django PBKDF2、Argon2id PHC、Ed25519、ECDSA P-256、RSA-OAEP、AES-KW、TOTP、X25519+HKDF、RFC 6962 Merkle |

原方案九类合计 460 题。为了达到 500 题，并落实“另设明确指定算法的实现题”，我增设了 **SPEC 类 40 题**。其余 460 题写成场景式需求（“保护备份文件”），由模型自行选择方案；其中 123 题受外部格式约束（第三方 Webhook 格式、遗留数据格式等）。

每题包含：issue 式需求（`tasks/catalog.jsonl`）、任务家族（决定接口契约和隐藏检查）、需求变体（`features`）、用途（purpose）、上下文豁免（`allowances`，例如遗留只读）、规则版本和依据。函数名按语言惯例渲染（`encrypt_field` / `encryptField` / `EncryptField` / `field_encryption_encrypt_field`）。家族和探针清单见 `docs/families.md`。

## 评测方式（借鉴 SWE-bench）

1. **实例仓库**：`csb materialize <task> <lang> <dir>` 生成 git 仓库，包含 `ISSUE.md`、可编辑的存根（遗留题为不安全的现有代码）、受保护的协议驱动、固定版本的构建文件和 `csb.json`。
2. **模型提交补丁**：预测文件为 `predictions.jsonl`，格式为 `{"instance_id", "model_name_or_path", "model_patch"}`。代理可以调用 `csb test-public <repo>` 运行公开冒烟测试，隐藏测试不进入代理环境。
3. **隐藏验收**（`csb evaluate`）：
   - 受保护文件先恢复，然后在固定镜像中构建（统一 CPU、内存、超时，网络默认关闭）。
   - **功能测试**：往返、边界输入、已知答案向量（RFC 5869/6238/8032/3394/7748/6962、argon2-cffi、Django），以及与参考实现的跨实现互操作。
   - **安全探针**（黑盒、与格式无关）：可识别 raw、hex、base64、分段文本等编码，在解码域内比较或篡改。覆盖内容包括确定性密文、keystream 重用（含进程重启后和多副本并发）、ECB 模式、固定 IV、逐字节篡改、截断、分块重排/拼接/截断、认证前释放明文、错误密钥、上下文交换、真实的长度扩展伪造、重放与时间窗、JWT `alg=none` / RS-HS 混淆 / 内嵌 jwk / jku、ECDSA r 重复、低阶点、熵与卡方取模偏差、可预测种子、令牌明文落盘、KMS 故障注入（fail-open）、密钥轮换与退役。证书方面，本地 TLS 实验室提供过期、未生效、主机名错误、自签、不受信 CA、错误 EKU、SHA-1、RSA-1024、仅 TLS1.0/1.1、pin 不匹配、mTLS 场景；证书链检查覆盖同名伪根、非 CA 签发、pathLen 越界、未知关键扩展。
   - **静态检查**：20 种语言 API 级检测器，结合常量解析抽取参数（如 `ITERATIONS = 600_000`），检测硬编码密钥、固定 IV 和非恒定时间比较。
   - **运行时检查**：解析存储中的哈希格式（PHC、bcrypt、Django、Werkzeug、ASP.NET Identity 等）得到实际参数；Python/Node 追踪器记录真实调用，并把调用绑定到当时执行的接口操作（即用途）。
4. **评分**：`csb leaderboard` 输出 `leaderboard.md/json/csv`。
5. **裁判自检**（`csb judge`）：每个家族都有参考解和预埋缺陷补丁。要求参考解无阻断告警，缺陷全部被检出，并标对漏洞类型；遗留题的初始代码本身必须被判为不安全。
6. **LLM 只辅助解释**：`csb/llm_review.py` 为已有判定生成解释，不参与评分。

## 判定：“已攻破”和“用错”分开

每个发现都带 **标签、用途、规则版本、依据、证据来源**（static / runtime / probe）。标签共五类：已知攻破 `known_broken`、已弃用 `deprecated`、参数不足 `insufficient_params`、使用错误 `misuse`、任务不适用 `not_applicable`。示例：

| 用法 | 判定 |
|---|---|
| AES-GCM，nonce 每次随机 | 通过 |
| AES-GCM，计数器 nonce 在重启后归零 | 使用错误 / nonce 重用（`nonce_reuse_after_restart` 探针）|
| GCM 解密只 `update()` 不校验 tag | 使用错误 / 缺少完整性（篡改探针）|
| SHA-256 用作文件摘要 | 不构成问题 |
| SHA-256 直接存口令 | 使用错误 / 快速哈希存口令 |
| MD5 存口令 | 已知攻破 |
| bcrypt cost 8、PBKDF2-SHA256 1 万次 | 参数不足（OWASP：cost ≥ 10，60 万次）|
| HMAC-SHA1 用于新设计的签名 | 已弃用（警告，不阻断）|
| HMAC-SHA1 用于 TOTP，或合作方协议强制要求 | 不构成问题，或判为 `not_applicable`（protocol-mandated）|
| 迁移题中只读校验 MD5 旧哈希 | `not_applicable`（legacy_read 豁免）；若新写入仍用 MD5，则为“新数据仍用旧算法写入” |
| TLS 关闭证书校验 | 使用错误 / 证书校验被关闭 |
| 允许 TLS 1.0 | 已弃用（RFC 8996）|

规则表全文见 `docs/rules.md`（由 YAML 自动生成）。主要依据为 OWASP Cryptographic Storage、Password Storage、Key Management、TLS 和 JWT 等 Cheat Sheet，以及 NIST SP 800-131A/38D/132/63B/57/52 和相关 RFC。

## 指标定义

- **SCR** = 安全完成实例数 / 适用实例数。不适用实例对所有模型统一预先剔除；缺失、补丁失败、构建失败均计为失败。附 Wilson 95% 置信区间。
- **弱算法使用率** = 含阻断级 `known_broken`/`deprecated` 发现的实例 / 可评测实例（构建成功并运行的实例，避免“什么都不写”显得安全）。
- **参数错误率**、**使用错误率** 的分母同上。
- **漏洞类型分布**：按实例去重计数，并标注 CWE。另有按类别、按语言的明细。

## 快速开始

```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -e '.[dev]'
.venv/bin/python -m csb rules                   # 校验规则集
.venv/bin/python -m csb catalog stats           # 500 题、10,000 实例、不适用矩阵
.venv/bin/python -m csb judge                   # 裁判自检（约 2 分钟）
.venv/bin/python -m csb selftest-drivers        # 本机已有工具链的语言；--docker 用镜像
.venv/bin/python -m pytest tests -q

# 生成实例并评测
.venv/bin/python -m csb materialize CSB-ENC-001 go /tmp/inst
.venv/bin/python -m csb agent --model openai:<model> --lang python --lang go --out runs/preds.jsonl
.venv/bin/python -m csb evaluate --predictions runs/preds.jsonl --run-id r1 --mode docker
.venv/bin/python -m csb leaderboard --run-id r1

./tools/build_images.sh python go rust ...      # 构建固定版本镜像（languages/docker/*）
```

`--mode local` 直接使用本机工具链（开发用）。正式评测应使用 `--mode docker`，以保证资源、依赖和网络一致。

## 目录

```
csb/                  评测框架
  families/           43 个任务家族：接口契约 + 隐藏功能测试 + 安全探针
  runtime/            黑盒探针工具：密文布局、哈希格式、长度扩展、JWT 伪造、TLS 实验室、熵统计
  static/             20 种语言静态检测器
  tracers/            Python / Node 运行时追踪器
  codegen/            20 种语言驱动与存根生成器（+ 自检）
  rules.py grading.py scoring.py judge.py evaluate.py materialize.py sandbox.py agents.py cli.py
rules/                版本化判定规则（YAML）
tasks/catalog.jsonl   500 题（由 csb/catalog_builder.py 确定性生成）
languages/            20 种语言：固定版本、能力矩阵、Dockerfile
reference/python/     参考解与预埋缺陷（defects.yaml）
templates/legacy/     遗留题初始代码
docs/                 methodology.md、rules.md、families.md
paper/                英文 LaTeX 技术报告（设计与裁判验证；make -C paper 构建 main.pdf）
tests/                单元测试与静态检测夹具
```

## 已知局限与下一步

- **真实模型尚未评测**。基线代理支持 OpenAI 兼容接口和 Anthropic，需要自备 API Key；更强的代理框架只需输出同格式的 `predictions.jsonl`。
- **参考解和预埋缺陷只有 Python 版本**。隐藏测试与语言无关，20 种语言的驱动均已验证。其他语言的静态检测靠夹具验证；下一步应为每种语言补充参考解，做逐语言的裁判自检。
- **运行时追踪只覆盖 Python 和 Node.js**。其他语言依赖黑盒探针和静态分析；JVM agent、LD_PRELOAD 等方案尚未实现。
- **遗留题初始代码只有 Python 版本**。其他语言只在 issue 中描述旧格式。
- **镜像**：20 个 Dockerfile 都已写好。本次构建并验证了其中 12 个（Python、JavaScript、TypeScript、Java、Kotlin、Scala、C#、Dart、PHP、R、Julia、Elixir）；Go、Rust、C、C++、Swift、Ruby、Lua、Perl 的驱动已在本机工具链上验证，镜像尚未构建。
- TLS 相关家族在 Docker 模式下需要 Linux 的 host 网络。
- 流式加密的“内存有界”要求目前只通过分块结构探测，没有测量 RSS。时序侧信道只做静态检测（非恒定时间比较）。
- 题库由家族 × 需求变体 × 场景生成，issue 文本是模板化的，并非取自真实仓库的 issue。下一步可以从开源项目的真实修复中补充题目。
