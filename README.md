# IDA Pro 9.4 授权工具（Node.js / Python 双实现）

生成 `idapro.hexlic` 授权文件，并可按需替换 IDA 核心二进制中内嵌的 RSA-1024 模数，使其接受该签名。

同一套逻辑的两份实现，**输出逐字节一致**：

| 文件 | 语言 | 依赖 | 说明 |
|---|---|---|---|
| `keygen-9.4.js` | Node.js | `fs` `crypto` | 参考实现，原始脚本 |
| `keygen-9.4.py` | Python 3.10+ | 仅标准库 | 移植版，`mypy --strict` 零告警 |

两份实现的签名、JSON 键序、文件长度完全对齐（`cmp` 可直接确认）。Python 版额外做了两件事：循环替换**全部**模数命中（原版 `indexOf` 只处理第一处），以及补丁默认走 dry-run、写盘前留 `.bak`。

## 快速开始

### Node.js

```bash
node keygen-9.4.js
# -> idapro.hexlic
```

脚本会在当前目录查找 `ida.dll` / `ida32.dll` / `libida.so` / `libida32.so` / `libida.dylib` / `libida32.dylib`，找到就直接改。**没有 dry-run，没有备份**——这是原始脚本的行为，跑之前自己先复制一份。

### Python

```bash
python3 keygen-9.4.py                                   # 只生成授权文件
python3 keygen-9.4.py --ida-dir /opt/ida                # 只报告，不改动
python3 keygen-9.4.py --ida-dir /opt/ida --apply        # 真正打补丁，写 .bak
python3 keygen-9.4.py --ida-dir /opt/ida -v --apply     # 顺带打印每处命中偏移
python3 keygen-9.4.py --ida-dir /opt/ida --revert       # 回滚：先报告
python3 keygen-9.4.py --ida-dir /opt/ida --revert --apply
python3 keygen-9.4.py --name nono --email me@mail.tld   # 自定义授权身份
```

选项：

```
-o, --out PATH        输出路径，默认 idapro.hexlic
--ida-dir PATH        含 IDA 二进制的目录；只有配 --apply 才会写盘
--apply               真正修改/还原二进制（默认只报告）
--revert              从 .bak 还原，而不是打补丁
-v, --verbose         打印每处命中的文件偏移
--name NAME           授权所有者，默认 auth
--email EMAIL         授权邮箱，默认 admin@hex-rays.com
--version VER         产品版本，默认 9.4
-q, --quiet           静默
```

生成授权文件不需要任何二进制在场。`--revert` 模式下完全不碰 `idapro.hexlic`。

把生成的 `idapro.hexlic` 放到 IDA 安装目录（或 `~/.idapro/` 下的 `ida.hexlic`，headless 场景用后者）。

## 实现细节

### 授权文件结构

```json
{"header":{"version":1},
 "payload":{"email":"...","licenses":[{...,"add_ons":[16 项]}],"name":"..."},
 "signature":"<256 hex chars>"}
```

16 个 add-on：`LUMINA TEAMS HEXX86 HEXX64 HEXARM HEXARM64 HEXMIPS HEXMIPS64 HEXPPC HEXPPC64 HEXRV HEXRV64 HEXARC HEXARC64 HEXV850 HEXDALVIK`。不含云组件。

`end_date` 的十年跨度（2024-08-10 → 2033-12-31）是原始脚本沿用的值。社区版注释称
有效期不得超过十年（`This can't be more than 10 years!`），此说法**未经验证**，
超出后是否被拒未做测试。

### 签名流程

1. 构造 payload，递归按 key 字典序排序、无空白地序列化成 JSON 字符串（键序错一位签名就废）。
2. `sha256` 该字符串 → 32 字节。
3. 塞进 127 字节块，偏移 `95..127`。
4. 整块与 127 字节 `PADKEY` 异或。`PADKEY` 实际是 **32 字节周期重复**（`pad[i] == pad[i+32]`）。
5. 首字节为 0 则置 1，避免整块被截断。
6. RSA：`m^d mod N`，输出 128 字节。

### 字节序（最容易踩的坑）

**不是标准 RSA，而且自身不统一。** 逐项：

| 元素 | 字节序 |
|---|---|
| 模数 `N` | **小端**读 |
| 私钥指数 `d` | **小端**读 |
| 消息块 | **大端**读 |
| 签名输出 | **小端**写，右侧零填充到 128 字节 |

任何一处"顺手修正"成教科书写法，产物立刻不可用。这是实测 16 种组合后定位到的唯一解，不是推导。

另外两个反直觉点：

- **模数不是 1024 位**。首字节 `0x3f`，实际 1022 位有效。用 `bit_length() == 1024` 做校验会直接抛异常，只能校验字节宽度。
- **私钥指数大于模数**（`0x8b3f…` vs `0x3f03…`）。数学上合法，`pow()` 不在乎，但任何 `d < N` 的合理性检查都会误杀。

### 二进制补丁

9.4 与旧版的差别：9.0–9.3 的公钥以明文模数 `EDFD425C…` 直接嵌在二进制里，只需改一个字节（`5C → CB`）。9.4 里这 128 字节被一层变换包住，明文串不再出现，因此改为**整块 128 字节替换**：

```
search : 29f4481f796f9f66…   (128 B)
replace: a107b71c8a08ba53…   (128 B)
```

等长替换，文件大小不变，不触碰 PE / ELF / Mach-O 头。命中数为 0 说明版本或文件不对。

Python 版用循环 `find` 处理全部命中；JS 原版 `indexOf` + 单次 `set` 在存在两处副本时会漏掉第二处（Linux 的 `libida.so` 实测有两处）。

macOS 上改完 `.dylib` 必须先移除旧签名再重签，否则加载时报
`Termination Reason: Namespace CODESIGNING, Code 2, Invalid Page`：

```bash
sudo codesign --remove-signature '/Applications/IDA Professional 9.4.app'
sudo codesign --force --deep --sign - '/Applications/IDA Professional 9.4.app'
```

打补丁前会为每个二进制留一份 `<name>.bak`。回滚不依赖脚本里的搜索串，
直接把备份写回去，并在还原后复核补丁串确实已消失：

```bash
python3 keygen-9.4.py --ida-dir /opt/ida --revert            # 只报告
python3 keygen-9.4.py --ida-dir /opt/ida --revert --apply    # 真的还原
```

备份不可信时拒绝执行——如果 `.bak` 里不含未打补丁的原始镜像（比如备份本身
就是改过的），脚本会报 `backup does not contain the unpatched image, refusing`
而不是覆盖回去。

## 验证

```bash
# 两份实现的产物应当完全相同
node keygen-9.4.js && mv idapro.hexlic /tmp/a.hexlic
python3 keygen-9.4.py -o /tmp/b.hexlic
cmp /tmp/a.hexlic /tmp/b.hexlic && echo IDENTICAL

# Python 版类型检查
mypy --strict --python-version 3.12 keygen-9.4.py
# Success: no issues found in 1 source file
```

补丁路径实测（无真实二进制时可用假文件验证逻辑）：

```bash
python3 keygen-9.4.py --ida-dir /tmp/idadir                    # 只报告
python3 keygen-9.4.py --ida-dir /tmp/idadir --apply            # 落盘，留 .bak
python3 keygen-9.4.py --ida-dir /tmp/idadir --apply            # 幂等：already patched
```

## 环境

- Node.js 18+（原脚本未用新版语法，更老的版本大概率也能跑）
- Python 3.10+（用到了 `X | None` 与 `slots=True`），无第三方依赖
- `mypy` 仅在开发时用

## 说明

仅供学习与研究，请支持正版。二进制补丁会改动商业软件的授权校验逻辑，分发或商用风险自负。
