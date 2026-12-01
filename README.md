# JiYuTrainer（二进制反编译产物）

这个仓库是 [imengyu/JiYuTrainer](https://github.com/imengyu/JiYuTrainer) 的 fork，**原始源码已全部删除**，内容替换为从官方发布二进制 `JiYuTrainer.exe`（v1.7.6.0515，2021-04-09 编译）里提取出来的东西。

## 为什么这么做

原项目于 2021 年停止维护，仓库 master 与发布出去的 exe 并不完全一致（例如主界面的「重放攻击」入口在仓库里被删掉了，但 exe 里还在）。为了确认"程序实际运行的行为"，这里以**二进制本体**为准：UI 页面直接从 exe 的资源里取出，内嵌模块也是从 exe 里拆出来的，只有这样才能还原出厂状态。

## 目录结构

```
ui/            内嵌 sciter 页面（从 exe 的 RC_DATA 资源原样取出，GBK 编码、CRLF）
  MainWindow.html     资源 103
  HelpWindow.html     资源 119
  UpdaterWindow.html  资源 121
  AttackWindow.html   资源 150
  ScanIPWindow.html   资源 152
bin/           内嵌模块（从 exe 的 BIN 资源取出）
  JiYuTrainerDriver.sys   11,264 字节，x86 内核驱动
  JiYuTrainerHooks.dll    611,328 字节，注入模块（含 BeaEngine）
  sciter.zip              2,786,630 字节，解出 sciter.dll
disasm/        JiYuTrainerDriver.sys 的反汇编（objdump, Intel 语法）
analysis/      PE 结构与导入表、完整逆向分析报告
```

## 可编译的源码在另一个分支

`master` 只有产物、不能编译。带新增功能的完整源码在 **[`source`](../../tree/source)** 分支：上游 v1.7.6 的全部工程，加上 SYSTEM 权限运行、svchost 进程名、随机进程名 + 守护保活三个设置项，`docs/` 里还有改动说明和编译记录。直接改那个分支来构建。

## 样本信息

- 文件名：JiYuTrainer.exe
- 大小：4,712,960 字节（本仓库的 `Release` 里另有一份 4,712,448 字节的 2021-08 重构建版）
- 架构：PE32 / x86，MSVC Linker 14.28
- 版本：`FileVersion 1.7.6.0515`、`ProductVersion 1.7.0.0`，CompanyName `快乐的梦鱼`
- 编译时间：2021-04-09（TimeDateStamp 1617986348）
- SHA256：`03231f35406136a3aa0c41b2e89375451177fe8cb025ed1341443b4bd4c21c7f`
- 未加壳、无混淆：5 个标准节，`.text` 熵 6.61，字符串全明文，调试目录保留原始 PDB 路径

## 恢复情况说明

- **UI 层**：5 个页面完整，与上游仓库相比仅主界面有 3 处差异（重放攻击入口、调试页命令表排版、两处间距）
- **二进制层**：驱动、Hook 模块、sciter 包完整，可直接使用
- **C++ 源码层**：无法恢复。exe 没有 PDB、没有符号表，反编译只能得到无符号汇编／伪 C，不能还原成可编译的工程；需要源码请回上游仓库

## 许可

上游采用 MIT 许可，本仓库保留原始 `LICENSE` 与版权声明（Copyright (c) 2019 Mengyu）。二进制资源版权归原作者所有，此处仅作存档与研究用途。

原本的反编译、提取与分析工作由 JimmyXiao 完成。
