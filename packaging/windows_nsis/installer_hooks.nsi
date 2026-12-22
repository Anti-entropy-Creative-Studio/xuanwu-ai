; Xuanwu AI Personal Solo — Windows NSIS Pre-Install & Pre-Uninstall Cleanup Hooks (WP-5.2-8)
; Automatically terminates lingering old processes, releases NTFS locks, clears stale WebView2
; caches and outdated overlay pointers while 100% preserving user ledgers and MEMORY.md.

!macro NSIS_HOOK_PREINSTALL
  DetailPrint "Stopping lingering Xuanwu AI Personal processes before upgrade..."
  nsExec::ExecToLog 'taskkill /F /T /IM "xuanwu_ai_personal_desktop.exe"'
  nsExec::ExecToLog 'taskkill /F /T /IM "xuanwu-desktop.exe"'
  nsExec::ExecToLog 'taskkill /F /T /IM "玄武 AI 个人版.exe"'
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command $\"$$r = [System.IO.Path]::GetFullPath('$INSTDIR\resources\runtime'); Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$r, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }$\""

  DetailPrint "Clearing stale WebView2 cache and runtime locks (preserving ledger.db and MEMORY.md)..."
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal.desktop\EBWebView\Default\Cache"
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal.desktop\EBWebView\Default\Code Cache"
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal.desktop\EBWebView\Default\GPUCache"
  RMDir /r "$LOCALAPPDATA\XuanwuAI-Personal\locks"
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal\locks"
  Delete "$LOCALAPPDATA\XuanwuAI-Personal\releases\active_release.json"
  Delete "$LOCALAPPDATA\ai.xuanwu.personal\releases\active_release.json"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Stopping Xuanwu AI Personal processes before uninstall..."
  nsExec::ExecToLog 'taskkill /F /T /IM "xuanwu_ai_personal_desktop.exe"'
  nsExec::ExecToLog 'taskkill /F /T /IM "xuanwu-desktop.exe"'
  nsExec::ExecToLog 'taskkill /F /T /IM "玄武 AI 个人版.exe"'
  nsExec::ExecToLog "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command $\"$$r = [System.IO.Path]::GetFullPath('$INSTDIR\resources\runtime'); Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$r, [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }$\""

  IfSilent _xw_skip_purge_prompt
  MessageBox MB_YESNO|MB_ICONQUESTION "是否同时清除本机运行缓存、旧热更层与 Windows 凭据库中的玄武个人版密钥？（不会删除对话账本与 MEMORY.md）" IDNO _xw_skip_purge_prompt
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal.desktop\EBWebView"
  RMDir /r "$LOCALAPPDATA\XuanwuAI-Personal\locks"
  RMDir /r "$LOCALAPPDATA\XuanwuAI-Personal\releases"
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal\locks"
  RMDir /r "$LOCALAPPDATA\ai.xuanwu.personal\releases"
  nsExec::ExecToLog 'cmdkey /delete:ai.xuanwu.personal.credentials:model_api_key'
  nsExec::ExecToLog 'cmdkey /delete:ai.xuanwu.personal.credentials:feishu_app_secret'
  _xw_skip_purge_prompt:
!macroend
