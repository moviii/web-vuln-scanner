# 為 Web Vulnerability Scanner 貢獻

> 本文件是英文版 [CONTRIBUTING.md](../../CONTRIBUTING.md) 的繁體中文（zh-TW）翻譯，翻譯所依據的來源 commit 為 `0b68c98b77315f46f02ef0d9e0257ec95f4c97d9`。若兩者內容不一致，請以英文版為準。

你可以透過改善報告儀表板、撰寫文件、翻譯指南，或測試報告的顯示方式來協助這個專案。這些工作都可以離線完成，並使用虛構的資料。

剛接觸 GitHub 嗎？請在網頁編輯器中[逐步完成你的第一個文件 pull request](../first-contribution.md)。

## 選擇一項任務

- 瀏覽 [good first issues](https://github.com/moviii/web-vuln-scanner/labels/good%20first%20issue)，尋找小而明確的變更；或瀏覽 [help wanted](https://github.com/moviii/web-vuln-scanner/labels/help%20wanted)，查看所有正在徵求貢獻者的任務清單。
- 查看討論串與相關的 pull request，確認是否已有人在進行。如果想認領一項任務，請留言說明你的做法。在開始較大的變更之前，請先詢問任何不清楚的需求。
- 如果是新想法，請說明它能幫助誰、他們遇到的困難，以及你會如何驗證這項改善。如有幫助，也可以附上一個合成範例。

## 準備 pull request

1. Fork 此儲存庫，並從最新的 `main` 建立一個短分支，例如 `docs/report-glossary`。對於小型的 Markdown 編輯，你可以使用 GitHub 的網頁編輯器。
2. 讓變更聚焦於單一問題。使用下方的檢查項目與議題中的驗收標準。
3. 對 `moviii/web-vuln-scanner:main` 開啟 pull request。說明你變更了什麼、如何檢查，以及任何限制。如果 pull request 完全解決了該議題，請用 `Closes #123` 連結它。
4. 回覆審查留言，並將修正推送到同一個分支。如果某項檢查失敗，請分享相關錯誤，並移除私人細節。

如需預覽 HTML 報告的說明，請參閱[報告儀表板預覽指南](../report-dashboard-preview.md)。

| 變更類型 | Pull request 中應包含的內容 |
| --- | --- |
| 文件 | 預覽 Markdown、逐一確認連結，並檢查標題與路徑。 |
| 報告設計 | 使用虛構資料。附上窄版手機寬度與桌面寬度下，變更前與變更後的截圖。檢查長文字與空狀態（empty state）。 |
| 無障礙 | 說明鍵盤導覽、可見的焦點（focus）、縮放，以及在不依賴顏色的情況下如何判讀資訊。 |
| 報告測試 | 說明涵蓋的案例、你在本機執行的測試指令與結果。讓測試保持離線且具決定性（deterministic）。 |
| 翻譯 | 連結到來源版本、保留檔案路徑與預留位置（placeholder），並提及任何需要第二位讀者確認的術語。 |

## 保護私人資訊

請使用虛構的範例，例如 `demo.invalid`。不要把真實報告、目標細節、憑證、cookie 或個人資訊放進 commit、截圖或公開討論中。只測試你擁有或已取得明確許可的系統。如果你發現敏感的安全性問題，請先私下聯絡維護者，再揭露細節。

## 社群與授權

請給予具體、尊重的回饋。解釋所要求的變更對使用者的影響，並協助新貢獻者理解下一步。只提交你有權依本專案 [MIT 授權條款](../../LICENSE) 分享的成果。
