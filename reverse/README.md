# 逆向辅助脚本

这里只保留 Ghidra 反编译/引用分析辅助脚本（`ghidra_scripts/`），不包含厂商固件、APK、反编译输出或设备数据。

脚本：

- `DumpDecomp.java`：按名称模式批量反编译函数并输出文本；
- `XrefsTo.java`：按字符串/地址查找引用并反编译引用函数；
- `XrefsToAddress.java`：按函数入口地址查找调用者/引用函数。

使用方式（需要自备 Ghidra 12.x 和你自己的分析工程）：

```bash
analyzeHeadless <projectDir> <projectName> -process <program> -noanalysis \
  -scriptPath reverse/ghidra_scripts \
  -postScript DumpDecomp.java out.txt <func-pattern>...
```

## 注意

- 只对你有权分析的设备/固件使用；
- 不上传/不包含厂商固件、APK、反编译输出；
- 反编译产物可能包含厂商/第三方内容，不要直接开源；仅保留必要的、脱敏的分析结论和脚本。
