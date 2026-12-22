package locale

func init() {
	for _, item := range [][2]string{
		{"%w: duplicate credential for %s on %s", "%w: %s 在 %s 的憑證重複"},
		{"%w: common credentials require a secret", "%w: 通用憑證需要密鑰"},
		{"%w: task credentials require a secret", "%w: 任務憑證需要密鑰"},
		{"archived task credential has invalid task id", "封存任務憑證的任務 ID 無效"},
		{"archived task credential metadata is invalid", "封存任務憑證的中介資料無效"},
		{"archived common credential snapshot is missing its secret", "封存的通用憑證快照缺少密鑰"},
		{"credential vault is disabled", "憑證庫已停用"},
		{"credential vault key is missing or invalid", "憑證庫金鑰缺少或無效"},
		{"credential vault can not decrypt existing credentials", "憑證庫無法解密既有憑證"},
		{"credential not found", "找不到憑證"},
		{"credential already exists", "憑證已存在"},
		{"task not found or unavailable for credential storage", "找不到任務或任務無法儲存憑證"},
		{"invalid credential input", "憑證輸入無效"},
		{"%w: domain is required and must be a valid bounded domain", "%w: 需要網域，且必須是有效的有界網域"},
		{"%w: username is required and must be bounded", "%w: 需要使用者名稱，且長度必須受限"},
		{"%w: auth_type must be bounded", "%w: 驗證類型長度必須受限"},
		{"%w: note must be bounded", "%w: 備註長度必須受限"},
		{"%w: secret payload exceeds 32 KiB", "%w: 密鑰載荷超過 32 KiB"},
		{"%w: domain host:port is invalid", "%w: 網域主機連接埠無效"},
		{"credential vault rotation requires the exclusive task archive worker lock", "憑證庫輪換需要獨佔任務封存工作鎖"},
		{"restore task_credentials: %w", "還原 task_credentials：%w"},
		{"restore archive package after failed final delete: %w", "最終刪除失敗後還原封存套件：%w"},
		{"%w: task credentials are unreadable", "%w: 無法讀取任務憑證"},
		{"restore staged archive package after failed final delete: %w", "最終刪除失敗後還原暫存封存套件：%w"},
		{"Secret parameters cannot have default values", "密碼參數不能有預設值"},
		{"archive purge path is not a regular file", "封存清除路徑不是一般檔案"},
		{"archive package is still present after removal", "移除後封存套件仍然存在"},
		{"[task-archive] pending purge retry deferred: %v", "[task-archive] 待處理清除重試已延後：%v"},
	} {
		Register(item[0], item[0])
		RegisterZH(item[0], item[1])
	}
}
