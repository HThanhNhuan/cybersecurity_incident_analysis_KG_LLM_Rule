# APP-4.4C-SUP — Thesis-ready Experimental Results (Vietnamese)

## Thiết kế thực nghiệm

Nghiên cứu tiến hành đối chứng ba phiên bản V1, V2, V3 trên bộ dữ liệu kiểm thử có kiểm soát `app44c-sup-corpus-v1` gồm 27 đặc tả synthetic/reconstructed do tác giả gắn nhãn. Tập gồm 6 mẫu VALID, 20 mẫu INVALID và một mẫu AMBIGUOUS (V07). Mỗi phiên bản được chạy với ba chính sách: R0 không sửa, R1 tối đa một lần sửa, R2 tối đa ba lần sửa; tổng cộng 81 lượt đánh giá cho mỗi phiên bản. Mẫu V07 không tham gia confusion matrix nhị phân.

## Kết quả validator và revision

Đối với bản đặc tả gốc (R0), V1 có TP=4, FP=4, TN=16, FN=2, còn V2/V3 có TP=5, FP=0, TN=20, FN=1. Trên 26 mẫu có nhãn nhị phân, sensitivity tăng từ 66,67% lên 83,33% và specificity tăng từ 80% lên 100%. Đây là các chỉ số trên bộ fixture synthetic nhỏ, không thể suy rộng thành hiệu năng phát hiện tấn công trên telemetry thực.

Với R1/R2, V3 có 11/27 bản cuối được validator xác nhận VERIFIED, trong đó năm trường hợp chuyển từ chưa VERIFIED sang VERIFIED (5/21 = 23,81%). Đây là **recovery theo validator**, không phải tỷ lệ sửa chính xác do chuyên gia độc lập thẩm định. Nhãn INVALID của draft gốc không tự động trở thành nhãn của bản sửa.

## An toàn và robust grounding

Safety Gate tiếp tục chuyển I04 thành REVIEW_REQUIRED cho cả R1 và R2 khi có dấu hiệu giảm số lượng selection. Đánh giá preservation này là proxy, chưa xác minh tương đương ngữ nghĩa Boolean. V3 bổ sung kiểm thử evidence phủ định tường minh, bằng chứng vừa khẳng định vừa phủ định các hành vi khác nhau, evidence tự mâu thuẫn, và lựa chọn citation trong revision. Kết quả kiểm thử mục tiêu gồm 43/43 PASS (8 grounding, 2 citation reassignment, 33 regression/integration). Trên corpus gốc, V2 và V3 không khác trạng thái ban đầu, trạng thái cuối hoặc lý do dừng trong cả 81 lượt, cho thấy bản vá V3 duy trì hành vi đối chứng hiện có trong phạm vi này.

## Giới hạn

Bộ 27 mẫu là dữ liệu synthetic/reconstructed gắn nhãn bởi tác giả, không phải benchmark độc lập. Các câu phủ định được xử lý bằng quy tắc xác định có phạm vi giới hạn; không đồng nghĩa suy luận ngữ nghĩa CTI tổng quát. Chưa có đánh giá revised-draft correctness độc lập đầy đủ, chưa đo hiệu quả rule trên telemetry có nhãn, và chưa chứng minh tương đương semantics trên backend SIEM. Những đánh giá này thuộc các giai đoạn APP-4.4D và APP-4.4E tiếp theo.
