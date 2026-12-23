# Dự thảo báo cáo luận văn — APP-4.4D

> **Trạng thái: phần phương pháp dự kiến.** Không trình bày phần này như kết quả thực nghiệm đã hoàn thành.

## Mục tiêu
Đánh giá các luật Sigma được hệ thống SigmaGen sinh ra trên ba khía cạnh tách biệt: tính hợp lệ của đặc tả/luật, mức tương thích với nguồn nhật ký và hiệu quả phát hiện trên dữ liệu kiểm thử có nhãn.

## Phương pháp
Quy trình đánh giá dự kiến gồm sáu cổng: (G1) xác minh đặc tả, (G2) phân tích cú pháp Sigma, (G3) chuyển đổi sang ngôn ngữ truy vấn đích, (G4) kiểm tra tương thích logsource và trường nhật ký, (G5) kiểm tra ngữ nghĩa điều kiện phát hiện, (G6) chạy replay thực nghiệm. Các cổng được ghi nhận riêng để tránh đồng nhất khả năng biên dịch với hiệu quả phát hiện.

Bộ dữ liệu chứa các sự kiện có nhãn ATTACK, BENIGN và UNKNOWN, gắn kèm mô tả nguồn gốc và căn cứ gán nhãn. Sự kiện không phù hợp logsource hoặc thiếu trường bắt buộc được thống kê riêng là SKIPPED, không đưa vào TP/FP/FN/TN. Sự kiện không có ground truth cũng được báo cáo riêng.

Các chỉ số Precision, Recall, F1 và False Positive Rate được tính từ confusion matrix trên các sự kiện đủ điều kiện ở mức event-level; trường hợp mẫu số bằng 0 được ghi N/A. Báo cáo phải nêu rõ dữ liệu synthetic hay thực tế, mức độc lập với quá trình phát triển, và số lượng sự kiện bị bỏ qua hoặc không đánh giá được.

## Liên hệ với kết quả trước
Các kết quả RULE-5/EXP-B có trong tài liệu trước đây sẽ được đối chiếu về phạm vi, logsource và provenance trước khi dùng làm baseline; không được mô tả là thử nghiệm APP-4.4D mới hay tập độc lập nếu chưa tái thực hiện và chứng minh độc lập.

## Kết quả
**Chưa có:** chỉ điền số liệu sau khi triển khai và chạy replay APP-4.4D có manifest, per-event trace và metric audit.
