# Outline thuyết trình — VERA: Khôi phục SBOM lỗi có định hướng lỗ hổng

> Slide tương ứng: [`slide_bao_ve_VERA.pptx`](slide_bao_ve_VERA.pptx) (template HUST, 30 slide).
> Thời lượng: khoảng 20 phút trình bày + 4–5 phút demo. Phụ lục chỉ dùng khi cần.
> Mọi số liệu là **kết quả trên tập test**, đọc trực tiếp từ `results/*.csv` (nguồn ghi ở chân mỗi slide).
> **Lưu ý:** số liệu đã được chấm lại bằng matcher đã sửa và đối chiếu với osv‑scanner (slide 20; báo cáo §6.9). Con số tiêu đề cũ là 0,17 → 0,63.
> Mạch kể: **vấn đề → vì sao → ý tưởng → kết quả → bài học**. Mỗi slide một ý; tiêu đề slide là câu kết luận.

| Phần | Slide | Thời gian |
|---|---|---|
| Mở đầu | 1 | 0,5 phút |
| Phần 1 — Vấn đề | 2–6 | 4 phút |
| Phần 2 — Ý tưởng của VERA | 7–11 | 5 phút |
| Phần 3 — Kết quả | 12–21 | 9 phút + demo |
| Phần 4 — Bài học | 22–25 | 2 phút |
| Phụ lục | 26–30 | khi được hỏi |

---

## Mở đầu

### Slide 1 — Trang bìa
- **KHÔI PHỤC SBOM LỖI** — bằng suy luận theo thời gian và AI Agent có kiểm chứng.
- Sinh viên: Hoàng Tấn Phúc · Giảng viên hướng dẫn: *(điền)* · Tháng 11/2026.

---

## Phần 1 — Một báo cáo “sạch” chưa chắc đã an toàn

### Slide 2 — Phân đoạn: Phần 1

### Slide 3 — Scanner báo “không có lỗ hổng” — nhưng thực tế có 285
- Hai số lớn: **0** lỗ hổng scanner tìm thấy trên SBOM của crawl4ai · **285** lỗ hổng thật (SBOM chuẩn từ lockfile).
- Câu chốt: *Scanner im lặng không phải vì phần mềm an toàn, mà vì nó không nhìn thấy gì.*
- Nguồn: repo `unclecode/crawl4ai` (PyPI) trong tập A; `results/rq1_per_sbom.csv`.

### Slide 4 — Vì sao? SBOM chỉ ghi “khoảng version” và thiếu phụ thuộc gián tiếp
- SBOM lỗi: **41** thư viện, **80%** chỉ ghi khoảng (vd. `^4.17.0`), không có phụ thuộc gián tiếp.
- Thực tế đã cài: **126** thư viện, version chính xác.
- Scanner chỉ khớp được *tên + version chính xác* → không khớp được gì.
- *Lời nói:* giải thích SBOM là danh sách thư viện của phần mềm.

### Slide 5 — Không phải ngoại lệ: SBOM thiếu lockfile bỏ sót gần hết lỗ hổng
- Biểu đồ: tỉ lệ lỗ hổng thật scanner tìm thấy trên SBOM manifest‑only — Maven **11,8%** (45/380), npm **1,6%** (23/1.466), PyPI **0,1%** (2/2.661).
- 85 SBOM thật do GitHub sinh: chỉ **52–80%** thư viện đủ thông tin để quét.
- Nguồn: `results/table_rq1_survey.csv`.

### Slide 6 — Câu hỏi: chỉ có SBOM lỗi trong tay, làm sao sửa đúng mà không bịa?
- Ba cách đang có và vì sao chưa đủ:
  - Chạy lại npm/uv: cần mã nguồn, môi trường và đúng thời điểm lock (Zhou et al., arXiv 2511.20313).
  - Hỏi AI (LLM): bịa tên package và version (Spracklen et al., USENIX Security 2025).
  - Công cụ hiện có: chỉ đo hoặc gộp SBOM (O’Donoghue et al., SCORED 2024; sbom‑unifier).
- **Mục tiêu:** khôi phục SBOM chỉ từ chính nó, mỗi sửa đổi có bằng chứng và mức tin cậy.
- So sánh đầy đủ với các giải pháp trong tài liệu: [`so_sanh_giai_phap.xlsx`](so_sanh_giai_phap.xlsx).

---

## Phần 2 — Ý tưởng của VERA

### Slide 7 — Phân đoạn: Phần 2

### Slide 8 — VERA: thuật toán làm phần chính, AI chỉ làm phần khó
- Sơ đồ: SBOM lỗi → **Lõi thuật toán** (① đoán version · ② tìm phụ thuộc gián tiếp · ③ nhận diện hệ điều hành) → **AI + kiểm chứng** (chỉ khi bế tắc, luôn được kiểm tra) → SBOM đã sửa + mức tin cậy.
- Kết quả: mỗi lỗ hổng được gắn mức *chắc chắn / có khả năng / có thể*.

### Slide 9 — Ý tưởng ①: đoán version giống cách package manager đã chọn
- Hình: `docs/img/temporal_model.png` (dữ liệu registry npm thật).
- Package manager cài version mới nhất thoả khoảng, tại lúc tạo lockfile.
- Không biết lúc đó → tính xác suất cho từng version (`ts − t_lock ~ Exp(μ)`).
- Ví dụ `express ^4.17.0`: 4.18.2 (0,86), 4.18.1 (0,10).
- *Lời nói:* thêm “neo” — cận dưới của khoảng khai báo cho biết lockfile phải tạo sau ngày nào; trộn với prior vì lockfile là hỗn hợp nhiều thời điểm (trên dev: neo giúp npm, PyPI tốt nhất khi không neo).

### Slide 10 — Ý tưởng ② và ③: tìm lại phụ thuộc gián tiếp và hệ điều hành
- ② Phụ thuộc gián tiếp: lấy quan hệ phụ thuộc từ deps.dev, tính lại version theo ngày SBOM; Maven đọc POM cha, BOM.
- ③ Hệ điều hành (container): Debian từ gói `base-files`; Alpine bằng dấu vân tay version gói trong CSDL OSV; vd. image ghost → Alpine 3.17 (đúng).

### Slide 11 — Ý tưởng ④: chỉ gọi AI khi đáng, và kiểm tra mọi câu trả lời
- Luồng: chỗ còn thiếu → có đổi kết luận lỗ hổng không? (VUG) → AI đề xuất (có công cụ tra cứu) → kiểm chứng trên registry.
- Kiểm chứng: tồn tại? đúng khoảng? phát hành trước ngày SBOM?
- Số lớn: **39 / 733** đề xuất của AI bị bác, vd. tên package tự bịa `@img/sharp_libvips_darwin_x64`.

---

## Phần 3 — Kết quả trên dữ liệu thật

### Slide 12 — Phân đoạn: Phần 3

### Slide 13 — Thử nghiệm trên dữ liệu thật, so với 5 cách làm khác
- Ba số lớn: **112** cặp SBOM thật (npm · PyPI · Maven) · **12** container (Debian · Alpine) · **364k** bản ghi lỗ hổng OSV (12/11/2026).
- So với: giữ nguyên · heuristic · chạy lại npm/uv · hỏi thẳng LLM · ReAct agent.
- Đánh giá: F1 phát hiện lỗ hổng trên 78 SBOM test; tỉ lệ bịa; chi phí.
- *Lời nói:* tập A gồm 40 npm, 40 PyPI và 32 bản phát hành Maven (19 artifact); chia 34 dev / 78 test, tham số chỉ chỉnh trên dev. Thêm **24 repo hold‑out** thu sau khi chốt phương pháp (đối chứng độc lập).

### Slide 14 — VERA tìm lại phần lớn lỗ hổng bị che: F1 tăng từ 0,24 lên 0,60
- Biểu đồ (78 SBOM test): SBOM gốc 0,24 · heuristic 0,31 · chạy lại npm/uv 0,43 · **VERA 0,60**.
- Hơn chạy lại npm/uv: **p = 0,003** (Wilcoxon cặp; giữ nguyên sau hiệu chỉnh Holm).
- Lỗ hổng nghiêm trọng (High/Critical): recall 0,04 → **0,57**.
- Nhanh hơn: 2,8 s so với 8,8 s mỗi SBOM.
- Lặp lại trên 24 repo mới (hold‑out): VERA **0,58**, chạy lại npm/uv 0,41.
- Nguồn: `results/table_main_natural.csv`, `results/table_holm.csv`, `results/table_paired_v2_holdout_natural.csv`.

### Slide 15 — Để AI tự làm một mình thì kết quả kém hơn và bịa dữ liệu
- Biểu đồ (cùng 36 SBOM): LLM hỏi thẳng 0,25 · **VERA 0,66**.
- Giá trị bịa: LLM hỏi thẳng **4,3–13,9%** (Qwen3.6 / Claude Opus 5) · VERA **0%**.
- ReAct agent cùng bộ công cụ: F1 chỉ 0,21–0,25, tốn 60k–115k token mỗi SBOM.
- Nguồn: `results/table_paired_natural_{qwen,opus,b4,b4_opus}.csv`.

### Slide 16 — Đặt đúng chỗ, AI có ích: khôi phục hệ điều hành cho container
- Biểu đồ (24 mẫu, container mất thông tin hệ điều hành): chỉ thuật toán 0,48 · **thuật toán + AI 0,65**.
- Có ý nghĩa thống kê: **p = 0,005**.
- `postgres:15.4-alpine3.18`: 0 → 36/44 lỗ hổng. Verifier bác 3/10 đề xuất distro (trong đó bác nhầm đề xuất đúng cho `redis`).
- *Lời nói:* trên SBOM lỗi tự nhiên, AI không thêm điểm so với thuật toán (0,66 = 0,66); trên SBOM suy giảm nặng, AI thêm 0,04–0,08 nhưng chưa có ý nghĩa thống kê sau hiệu chỉnh (phụ lục B).
- Nguồn: `results/table_paired_containers_heavy.csv`.

### Slide 17 — Thành phần quan trọng nhất: tìm lại phụ thuộc gián tiếp
- Biểu đồ (78 SBOM test, bỏ từng thành phần): đầy đủ 0,60 · bỏ ② phụ thuộc gián tiếp **0,41** · bỏ ① đoán version 0,50 · bỏ neo thời gian 0,61.
- Bỏ ①: xác suất kém tin cậy gấp đôi (Brier 0,25 → 0,56). Bỏ neo: thêm báo động giả (precision 0,74 → 0,67).
- Nguồn: `results/table_ablation.csv`.

### Slide 18 — Ưu tiên theo lỗ hổng: cùng kết quả với chưa tới nửa số lần gọi AI
- Hai số lớn: **≈ 5,5** lần gọi AI/SBOM (ưu tiên theo lỗ hổng, VUG) · **≈ 12** lần (theo thứ tự xuất hiện).
- Cùng đạt F1 tối đa ≈ 0,665 trên 24 SBOM suy giảm nặng. Lợi ích tuyệt đối về F1 nhỏ vì thuật toán đã làm phần lớn.
- Nguồn: `results/table_rq5_budget.csv`.

### Slide 19 — Cải tiến: tìm lại thư viện bị xoá, đầy đủ hơn trên SBOM hỏng nặng
- Hai ý: **closure** — nếu A có mặt thì mọi thứ A yêu cầu cũng có mặt, lặp tới khi không còn gì để thêm; **release‑train** — thư viện cùng họ (`@babel/*`) thường cùng version.
- So sánh bản đầu và bản cải tiến trên cùng mẫu (hình `figures/v1_vs_v2.png`): suy giảm nặng test 0,63 → **0,65** · hold‑out 0,64 → **0,70** · có AI (n = 48) 0,67 → **0,71**.
- Recall lỗ hổng 0,60 → **0,72**; F1 component 0,77 → 0,85.
- Giới hạn: SBOM lỗi tự nhiên **không đổi** (0,60); mức tăng F1 nhỏ, không còn ý nghĩa sau hiệu chỉnh Holm; precision giảm 0,83 → 0,76.
- Nguồn: `results/table_v1_vs_v2.csv`, `results/table_paired_v2_heavy_llm.csv`.

### Slide 20 — Tự kiểm tra: đối chiếu công cụ chuẩn, ba ý tưởng không hiệu quả
- Trái — đối chiếu **osv‑scanner** trên 30 SBOM: phát hiện một lỗi chấm điểm ban đầu (áp nhầm dải version của package khác trong cùng advisory) → sửa → chấm lại 2.277 run. Sau sửa: **1.052 / 1.052** phát hiện được xác nhận. Con số chính: 0,17 → 0,63 thành **0,24 → 0,60**; thứ hạng không đổi.
- Phải — ba kết quả âm tính:
  - AI đề xuất version + kiểm chứng: 95% qua verifier nhưng chỉ **47% đúng**.
  - Suy luận chung thời điểm lock: dev giảm, test tăng, hold‑out trái chiều → không bật mặc định.
  - npm dedupe: không tác động.
- Nguồn: `results/table_osv_agreement.csv`, `results/table_v2_proposals.csv`, `results/table_paired_v2_ablation_*.csv`.

### Slide 21 — Demo: công cụ VERA
Năm bước trên giao diện Streamlit (`streamlit run app/streamlit_app.py`), mẫu npm `chrome-devtools-mcp` (lỗi tự nhiên; tuỳ chọn: đổi sang “Suy giảm nặng” để thấy closure):
1. **Chẩn đoán** — SBOM thiếu gì?
2. **Khôi phục** — sửa gì, bằng chứng nào, biểu đồ P(version).
3. **Lỗ hổng** — trước / sau khi sửa, so với ground truth.
4. **Đồ thị** — đường từ gốc tới thư viện có lỗ hổng.
5. **AI trace** — AI đề xuất, verifier duyệt.
- Dự phòng: chạy với `VERA_OFFLINE=1` (toàn bộ từ cache) nếu mất mạng; chuẩn bị sẵn ảnh chụp màn hình.

---

## Phần 4 — Bài học và hướng tiếp theo

### Slide 22 — Phân đoạn: Phần 4

### Slide 23 — Còn hạn chế — và hướng đi tiếp

| Hạn chế | Hướng tiếp theo |
|---|---|
| Thư viện tìm lại có version chưa chắc → thêm báo động giả | Ước lượng version tốt hơn cho thư viện được tìm lại |
| Tập tinh chỉnh nhỏ (34 SBOM), chọn thành phần chưa ổn định | Tập tinh chỉnh lớn hơn |
| Verifier bảo thủ, bác nhầm đề xuất đúng | Verifier cho điểm theo xác suất |
| Chưa xét mã có thực sự được gọi | Kết hợp phân tích reachability |

### Slide 24 — Ba điều rút ra
1. **SBOM lỗi che gần hết lỗ hổng** — scanner “sạch” không có nghĩa là an toàn.
2. **Hiểu cách package manager chọn version** — giải phần lớn: F1 0,24 → 0,60, lặp lại trên 24 repo mới.
3. **AI hữu ích khi đứng sau thuật toán** — và mọi câu trả lời đều được kiểm chứng; giao AI việc nhận diện, không phải đoán version.
- Đóng góp: bộ dữ liệu SBOM‑RepairBench · phương pháp VERA · đánh giá thực nghiệm · công cụ mã nguồn mở.

### Slide 25 — Xin cảm ơn
- Hoàng Tấn Phúc · phuc.ht235189@sis.hust.edu.vn · github.com/htphuc1208/recovery_sbom

---

## Phụ lục (dùng khi được hỏi)

| Slide | Nội dung | Nguồn |
|---|---|---|
| 26 — Phụ lục A | F1 theo hệ sinh thái: Maven 0,86 / npm 0,41 / PyPI 0,54 (chạy lại npm/uv: 0,68 / 0,34 / 0,28) | `results/table_main_natural.csv` |
| 27 — Phụ lục B | Kiểm định Wilcoxon cặp + hiệu chỉnh Holm theo câu hỏi nghiên cứu (gồm họ so sánh bản đầu và bản cải tiến) | `results/table_holm.csv` |
| 28 — Phụ lục C | Độ tin cậy của xác suất lỗ hổng (biểu đồ hiệu chỉnh, Brier 0,25) | `results/table_calibration.csv` |
| 29 — Phụ lục D | Micro‑F1 (gộp 3.481 lỗ hổng): VERA 0,60 so với chạy lại npm/uv 0,35 | `results/table_micro.csv` |
| 30 — Tài liệu tham khảo | 12 tài liệu | `docs/bao_cao.md` |

---

## Nguồn số liệu cho từng slide

| Slide | File |
|---|---|
| 3–4 | `data/bench/A/pypi/unclecode__crawl4ai/`, `results/rq1_per_sbom.csv` |
| 5 | `results/table_rq1_survey.csv` |
| 9 | `docs/img/temporal_model.png`, `results/tuning_dev.csv` |
| 11 | Thống kê verifier — `docs/bao_cao.md` §6.5 |
| 14 | `results/table_main_natural.csv`, `results/table_holm.csv` |
| 15 | `results/table_paired_natural_qwen.csv`, `..._opus.csv`, `..._b4.csv`, `..._b4_opus.csv` |
| 16 | `results/table_paired_containers_heavy.csv` |
| 17 | `results/table_ablation.csv` |
| 18 | `results/table_rq5_budget.csv` |
| 19 | `results/table_v1_vs_v2.csv`, `figures/v1_vs_v2.png` |
| 20 | `results/table_osv_agreement.csv`, `results/table_v2_proposals.csv`, `results/table_paired_v2_ablation_*.csv` |
| 26–29 | `results/table_main_natural.csv`, `table_holm.csv`, `table_calibration.csv`, `table_micro.csv` |
