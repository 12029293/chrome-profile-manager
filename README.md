# Chrome 资料管理器 (Chrome Profile Manager)

版本：**0.01**

仿 Chrome 原生「谁在使用 Chrome？」资料选择页的桌面应用，用于**批量创建 / 修改 Chrome 用户资料**，并统一设置起始页、扩展程序、书签、外观与隐私。

![应用界面](app_icon.png)

## 功能

| 模块 | 说明 |
|---|---|
| 资料选择页 | 仿 Chrome 原生界面；网格/列表视图、搜索、运行状态点、上次使用时间、扩展/书签数量 |
| 批量创建 | 按「前缀 + 序号」批量生成资料；可套用空白 / 克隆「默认」/ 我的装机模板 |
| 用户资料 | 批量改名（查找/替换/后缀）、主题色、原生头像、复制、删除、桌面快捷方式 |
| 起始页 | 启动模式（新标签页 / 继续上次 / 特定网址组）、新标签页选项 |
| 扩展程序 | 统一扩展清单（安装并启用 / 仅启用 / 禁用 / 卸载 / 不处理）、从商店添加、导入本地未打包扩展、固定到工具栏 |
| 书签 | 来源选择、合并 / 追加 / 覆盖、自动去重、导入 HTML、差异预览 |
| 外观与隐私 | 页面缩放、下载位置、默认搜索引擎（Chrome 官方策略）、隐私开关 |
| 导入 / 导出 | 导出配置文件、导入为装机模板、立即备份全部资料 |
| 操作记录 | 每次应用自动备份，支持一键回滚 |

## 技术要点

- **完整性签名**：直接读写 Chrome 的 `Secure Preferences`，写入时按 Chrome 规则重算 HMAC-SHA256（`device_id + 路径 + 序列化值`，键按字典序），避免被 Chrome 判定为外部篡改而重置。
- **原生头像提取**：从 Chrome 安装目录的 `chrome_200_percent.pak` 中解析 pak v5 结构，定位最长连续正方形图片段，通过 `/api/avatar/<k>.png` 提供 29 张官方原生头像。
- **扩展 ID 生成**：未打包扩展按 Chromium `GenerateIdForPath` 规则（路径规范化后 SHA256 前 16 字节映射到 `a-p`）生成真实 ID；商店扩展通过 `HKCU\Software\Google\Chrome\Extensions` 的 `update_url` 由 Chrome 自动下载安装。
- **默认搜索引擎**：使用 Chrome 官方策略 `HKCU\Software\Policies\Google\Chrome\DefaultSearchProvider`，稳定生效。
- **运行状态检测**：按 `MainWindowHandle` 判断有窗口的 Chrome 进程归属，区分「有窗口」与「仅后台进程」。

## 目录结构

```
chrome-profile-manager/
├── ChromeProfileManager.py      # 后端：配置读写、签名计算、HTTP API 服务
├── ChromeProfileManagerApp.py   # 桌面应用入口（pywebview 无边框窗口）
├── 启动管理器.pyw                # 双击启动（起服务 + 打开界面）
├── ui/
│   ├── index.html               # 前端单文件（HTML + CSS + JS 内联）
│   └── README-给Agent的交接说明.md
├── app_icon.ico / app_icon.png
└── ChromeProfileManager.spec    # PyInstaller 打包配置
```

## 运行

### 依赖

```bash
pip install pywebview
```

### 启动

```bash
# 方式一：桌面应用窗口（推荐）
python ChromeProfileManagerApp.py

# 方式二：双击 启动管理器.pyw

# 方式三：仅启动后端 API 服务（浏览器访问 http://127.0.0.1:8765）
python ChromeProfileManager.py --serve --port 8765
```

### 命令行

```bash
python ChromeProfileManager.py list-profiles
python ChromeProfileManager.py verify --profile "Profile 1"
python ChromeProfileManager.py set-homepage --profile "Profile 1" --homepage "https://example.com" --is-new-tabpage 0
python ChromeProfileManager.py add-bookmark --profile "Profile 1" --name "示例" --url "https://example.com"
```

### 打包

```bash
pip install pyinstaller
python -m PyInstaller --noconfirm --clean --windowed --name ChromeProfileManager \
  --icon app_icon.ico --add-data "ui;ui" --collect-all webview ChromeProfileManagerApp.py
```

产物：`dist/ChromeProfileManager/ChromeProfileManager.exe`

## 使用注意

1. **操作前请关闭 Chrome**。Chrome 运行时会用内存中的配置覆盖磁盘文件，导致写入失效；应用会检测并提示，也可选择「强制结束 Chrome」或「强制继续」。
2. 所有修改在**重启 Chrome 后生效**。
3. 仅用于管理本机自己的 Chrome 配置；每次写入前自动备份到 `backups/`，可在「操作记录」中回滚。
4. 仅支持 Windows（依赖 Win32 API、注册表与 WebView2）。

## 已知限制

以下为 Chrome 本身的限制，程序无法突破：

- 资料只能存放在 Chrome 用户数据目录（无「存储位置」自定义）
- 无「资料分组」概念（界面中的分组仅用于展示）
- 头像仅支持 Chrome 内置头像（无自定义图片）
- 新标签页背景无公开配置接口
- Chrome 运行时的改名/头像修改会在其退出时被覆盖

## 许可证

MIT
