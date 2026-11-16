# VERA: Khôi phục SBOM lỗi có định hướng lỗ hổng bằng suy luận ràng buộc–thời gian và AI Agent có kiểm chứng

*Báo cáo dự án — Hoàng Tấn Phúc — 11/2026 (bản v2: số liệu đã chấm lại bằng matcher đã đối chiếu với osv‑scanner)*

---

## Tóm tắt

SBOM (Software Bill of Materials) là nền tảng của quản lý lỗ hổng chuỗi cung ứng phần mềm, nhưng SBOM thực tế thường
"lỗi": thiếu version hoặc chỉ ghi khoảng version (range), thiếu/sai Package URL (PURL), thiếu groupId Maven, thiếu
distro của gói hệ điều hành, và đặc biệt là **thiếu toàn bộ phụ thuộc bắc cầu (transitive)**. Một scanner lỗ hổng chỉ
khớp được `(ecosystem, tên, version chính xác)`, nên các lỗi trên làm **mất gần như toàn bộ lỗ hổng**.

Dự án đề xuất **VERA** (*Vulnerability-aware Evidence-grounded Repair Agent*), một phương pháp lai ký hiệu–LLM gồm:
(1) **mô hình resolver theo thời gian** (temporal resolver model) biến một range không giải được thành phân phối xác suất
có hiệu chỉnh trên các version; (2) **neo thời gian từ cận dưới khai báo** (declared‑floor anchoring) và ràng buộc
chéo giữa các component; (3) **khôi phục đồ thị transitive**; (4) **dấu vân tay bản phát hành OS từ chính CSDL lỗ hổng**;
(5) **ưu tiên theo bất định lỗ hổng (VUG)** để phân bổ ngân sách cho AI Agent; (6) **agent LLM có verifier** — mọi giá trị
phải được bằng chứng registry xác nhận; và (7) **báo cáo lỗ hổng xác suất** (confirmed / likely / possible).

Đánh giá trên **dữ liệu thật** — 112 cặp (SBOM lỗi tự nhiên, SBOM chuẩn) từ repo GitHub có lockfile (npm, PyPI) và SBOM
do build tool công bố trên Maven Central, 12 container image (Debian/Alpine) và khảo sát SBOM GitHub dependency graph —
với snapshot OSV cố định. Kết quả chính (tập test): trên SBOM lỗi tự nhiên, scanner chạy trên SBOM gốc chỉ đạt
vuln F1 = 0.24; phần ký hiệu của VERA nâng lên **0.60** (so với 0.31 của heuristic và 0.43 của re‑resolve bằng chính
package manager, p = 0.003), recall lỗ hổng High/Critical từ 0.04 lên 0.57; LLM agent tổng quát (zero‑shot hoặc ReAct)
chỉ đạt 0.21–0.29 và sinh 1–14% giá trị không tồn tại. LLM agent có kiểm chứng mang lại lợi ích ở các lỗi **định danh**:
khôi phục distro cho container (F1 0.48 → 0.65, p = 0.005) và groupId Maven (0.61 → 0.73 với Qwen3.5‑122B), với 0% hallucination.
Trên 24 repo hold‑out thu sau khi đóng băng phương pháp, kết quả lặp lại (VERA 0.58, re‑resolve 0.41).

**Bản v2 (11/2026)** bổ sung: (a) khôi phục component bị xoá bằng **tính đóng của đồ thị phụ thuộc** (closure), bằng chứng
**release‑train** và timestamp từ ngày phát hành của artifact gốc — trên SBOM suy giảm nặng recall lỗ hổng tăng 0.60 → 0.72,
vuln F1 +0.02 (test), +0.07 (hold‑out), +0.04 (có agent, n = 48), không đổi trên SBOM lỗi tự nhiên; (b) **đối chiếu matcher
lỗ hổng với osv‑scanner**, qua đó phát hiện và sửa một lỗi chấm điểm của v1 — toàn bộ số liệu trong báo cáo này đã được chấm
lại (§6.9; con số tiêu đề cũ là 0.17 → 0.63), matcher sau sửa khớp 100% với osv‑scanner; (c) ba **kết quả âm tính**: LLM đề
xuất version dù được kiểm chứng trên registry vẫn kém mô hình thời gian, suy luận thời điểm lock chung không ổn định qua các
tập dữ liệu, npm dedupe không có tác động (§6.8).

---

## 1. Bối cảnh và vấn đề

* Các văn bản như EO 14028 và NTIA "minimum elements" yêu cầu SBOM có tối thiểu: supplier, tên, version, định danh duy nhất,
  quan hệ phụ thuộc, tác giả, thời điểm.
* Nghiên cứu thực nghiệm cho thấy công cụ sinh SBOM thiếu nhất quán và chất lượng SBOM ảnh hưởng mạnh tới kết quả quét lỗ
  hổng (O'Donoghue et al., SCORED'24). Khi **không có lockfile**, Syft/Trivy chỉ resolve được phụ thuộc trực tiếp có
  version cố định (Zhou et al., arXiv 2511.20313) — thậm chí trả về SBOM rỗng.
* Bài toán: *cho một SBOM lỗi (không có quyền truy cập mã nguồn/artifact), khôi phục các trường và component bị thiếu sao
  cho đánh giá lỗ hổng tiến gần nhất tới đánh giá trên SBOM chuẩn, kèm bằng chứng và độ tin cậy cho từng sửa đổi.*

## 2. Tổng quan nghiên cứu liên quan

| Công trình | Nội dung | Khác biệt với dự án |
|---|---|---|
| Xia et al., ICSE 2023 — *An Empirical Study on SBOM: Where We Stand and the Road Ahead* | Phỏng vấn/khảo sát người dùng SBOM; thách thức về độ đầy đủ, công cụ | Khảo sát định tính, không đề xuất khôi phục |
| Stalnaker et al., ICSE 2024 — *BOMs Away!* | 138 người thực hành, 12 thách thức (thiếu sót công cụ, kiểm chứng, bảo trì SBOM) | Định tính |
| O'Donoghue et al., SCORED 2024 — *Impacts of SBOM Generation on Vulnerability Detection* | Biến thiên lớn của kết quả quét lỗ hổng do công cụ sinh SBOM | Đo tác động, không sửa |
| Zhou, Dacier, Konstantinou, arXiv 2511.20313 — *A Reality Check on SBOM-based Vulnerability Management* | Lockfile + package manager mạnh → SBOM chính xác; 92% FP do mã không reachable | Ủng hộ chọn lockfile làm ground truth |
| Gamage et al., MSR 2025 — *Software Bills of Materials in Maven Central* | 14.071 SBOM công bố trên Maven Central | Nguồn ground truth Maven của dự án |
| Moriwaki, arXiv 2608.30708 — *sbom-unifier* | Gộp nhiều SBOM, bổ sung trường theo luật ưu tiên tất định | Cần nhiều SBOM đầu vào, không suy luận version/transitive, không LLM |
| Các nghiên cứu so sánh công cụ (arXiv 2402.11151, 2409.1214, 2601.05622, 2609.19920) | Công cụ không nhất quán; recall phụ thuộc < 58,5% | Đánh giá công cụ, không khôi phục |

Theo khảo sát của chúng tôi (11/2026), **chưa có công trình nào khôi phục SBOM lỗi bằng AI agent**, và chưa có công trình
nào tối ưu việc khôi phục theo **tác động lên đánh giá lỗ hổng**.

## 3. Phương pháp VERA

```
SBOM lỗi ──► (1) Chẩn đoán lỗi ──► (2) Định danh ký hiệu (PEP 503, registry, groupId, distro, fingerprint OSV)
                                        │
                                        ▼
            (3) Neo thời gian: t_lock ≥ max(ngày phát hành cận dưới của mọi range khai báo)
                                        │
                                        ▼
            (4) Temporal resolver model ─► phân phối P(version) cho mỗi component
            (5) Ràng buộc chéo (requirements của các component khác) ─► thu hẹp phân phối
            (6) Khôi phục transitive (đồ thị deps.dev + resolver thời gian tại timestamp SBOM)
                                        │
                                        ▼
            (7) VUG: xếp hạng task theo khối lượng lỗ hổng có thể thay đổi / chi phí
            (8) LLM agent (tool-use) cho task mơ hồ ─► Verifier (registry, range, thời gian, bằng chứng)
                                        │
                                        ▼
            SBOM CycloneDX 1.6 đã sửa (provenance + confidence) + báo cáo lỗ hổng xác suất
```
v2 thêm vào bước (4) bằng chứng release‑train, và thêm bước (6′) *closure* cho SBOM không có dạng manifest (§3.8).

### 3.1 Temporal resolver model (đóng góp cốt lõi)
Package manager resolve range thành **version cao nhất thoả mãn và đã phát hành tại thời điểm lock** `t_lock`. `t_lock`
chưa biết nhưng `t_lock ≤ ts` (timestamp SBOM). Đặt `X = ts − t_lock ~ Exponential(μ)`. Sắp các version thoả range theo
ngày phát hành `p_1 < p_2 < …`; trong khoảng `[p_i, p_{i+1})` version được chọn là `r_i = max_{j≤i} v_j`. Khi đó
`P(v) = Σ_{i: r_i = v} [e^{−(ts−p_{i+1})/μ} − e^{−(ts−p_i)/μ}]` (chuẩn hoá). Công thức tính đúng (không lấy mẫu), xử lý
được backport (version cũ phát hành muộn).

### 3.2 Declared‑floor anchoring và mô hình hỗn hợp
Nếu manifest khai báo `^4.18.2`, version 4.18.2 phải tồn tại khi lock được tạo ⇒ `t_lock ≥ max_i pub(min_satisfying(range_i))`.
Vì npm/uv **không nâng version đã lock khi thêm phụ thuộc mới**, lockfile là hỗn hợp nhiều thời điểm; do đó dùng phân phối
hỗn hợp `P = w·P_{anchor} + (1−w)·P_{prior}`. Tham số `(μ, w)` tinh chỉnh **chỉ trên tập dev** (25% repo, theo hash tên):
npm `μ=120 ngày, w=0.5`; PyPI `μ=60, w=0` (lockfile Python hầu như không refresh đồng loạt); Maven không nhạy.

### 3.3 Ràng buộc chéo và khôi phục transitive
Requirements khai báo của các component đã biết version (PyPI `requires_dist`, npm `dependencies`, Maven qua deps.dev) được
giao với range của component đang bất định. Với SBOM có dấu hiệu "chỉ phụ thuộc trực tiếp", VERA lấy cạnh và requirement
của đồ thị phụ thuộc từ deps.dev rồi **tự resolve lại từng node bằng temporal model tại `ts`** (deps.dev resolve tại
thời điểm crawl của nó, không phải thời điểm của SBOM). Maven dùng "nearest‑wins" và resolve `${property}` /
`dependencyManagement` qua chuỗi parent pom và BOM import.

### 3.4 Dấu vân tay bản phát hành OS
Gói `deb`/`apk` thiếu `distro` không thể quét (scanner không chọn được namespace CSDL). VERA chấm điểm mỗi bản phát hành
theo số cặp `(source package, version)` xuất hiện *nguyên văn* trong các sự kiện fixed/introduced của advisory OSV cho bản
đó; chỉ chấp nhận người thắng rõ ràng. Ca không rõ → LLM; đề xuất của LLM bị **bác** nếu mâu thuẫn với dấu vân tay.

### 3.5 VUG — Vulnerability‑Uncertainty‑Guided prioritisation
* Task version: `D(c) = Σ_v P(v)·sev(V(v) Δ V(mode))` — khối lượng mức nghiêm trọng của lỗ hổng sẽ báo sai nếu chọn sai.
* Task định danh: tổng mức nghiêm trọng của mọi advisory OSV từng gắn với tên đó (tên "dễ có lỗ hổng" trước).
* Ưu tiên = giá trị / chi phí; task có giá trị 0 **không thể** thay đổi kết luận lỗ hổng nên đẩy xuống cuối.

### 3.6 Agent LLM có verifier
Agent (ReAct, tool calling) có các tool `registry_lookup`, `list_versions`, `get_requirements`, `maven_resolve`,
`osv_lookup`, `submit_fix`. Mỗi kết quả tool được gán mã bằng chứng `E1, E2…`. **Verifier** chỉ chấp nhận đề xuất khi:
package tồn tại trên registry, version tồn tại, thoả range khai báo, phát hành trước `ts`, và có trích dẫn bằng chứng hợp
lệ; nếu không, trả lý do cho agent sửa một lần.

### 3.7 Báo cáo lỗ hổng xác suất
`P(vuln) = Σ_v P(v)·1[v bị ảnh hưởng]`, phân tầng *confirmed* (≥0.95), *likely* (≥0.5), *possible* (<0.5). Metric chính
dùng ngưỡng 0.5; tầng *possible* là danh sách cần con người xem xét.

### 3.8 Các thành phần của v2
Mặc định (được chọn trên tập dev, `bench/tune.py v2`):
* **Closure — tính đóng của đồ thị phụ thuộc** (`graph_completion.closure`). Nếu `A@v` có trong SBOM thì mọi thứ `A@v` yêu
  cầu cũng phải được cài. Với SBOM *không* có dạng manifest, VERA lấy requirement trực tiếp của từng component có version
  (npm `dependencies` không tính optional; PyPI `requires_dist` với marker đánh giá cho CPython/Linux; Maven: phụ thuộc DIRECT
  trong đồ thị đã resolve của deps.dev), thêm package bị thiếu với version từ temporal model, rồi lặp tới điểm bất động.
  Mỗi component thêm vào mang provenance `closure` và bằng chứng "được yêu cầu bởi X".
* **Release‑train mềm** (`candidates._boost_siblings`). Version trùng với các component cùng namespace (`@babel/*`,
  `org.eclipse.jetty:*`) được nhân tỉ số hợp lý `1 + κ·w`, `w = k/(n+1)` là tỉ lệ anh em ở version đó (co lại khi ít anh em);
  không lọc cứng, nên namespace có các package đánh version độc lập không bị ảnh hưởng. `κ = 3000`.
* **Timestamp từ artifact gốc.** SBOM thiếu timestamp (26/32 SBOM Maven) dùng ngày phát hành của component gốc làm cận trên
  thời điểm build, thay cho giờ hệ thống.
* Bỏ task *version* của agent (tốn ~24 lời gọi LLM/SBOM, không đổi kết quả — §6.2); giữ task định danh và distro.

Tuỳ chọn (không vượt qua cổng dev, báo cáo như ablation ở §6.8):
* **Suy luận thời điểm lock** (`vera/locktime.py`): các component còn version là bằng chứng về thời điểm resolve — "cửa sổ"
  `[pub(v), pub(bản kế tiếp thoả các range mà component cha áp lên))`, cận dưới `t ≥ pub(v)`, cận dưới từ range khai báo — đưa
  vào posterior trên lưới ngày với likelihood robust `ε + (1−ε)·1[t ∈ I]` (mô hình *shared*) hoặc ước lượng phân phối thời
  điểm resolve bằng EM cho dữ liệu kiểm duyệt khoảng (mô hình *population*); temporal model dùng posterior này thay prior mũ.
* **LLM đề xuất version có kiểm chứng** (`vera/agent/proposals.py`): một lời gọi cho mỗi lô 60 component, cập nhật mềm
  `P' = α·δ(v) + (1−α)·P` chỉ khi đề xuất tồn tại, thoả range, phát hành trước `ts` và nằm trong tập ứng viên.
* **npm dedupe**: không thêm bản sao khi một version đã chọn thoả requirement khác.

## 4. Dữ liệu (SBOM‑RepairBench)

| Tập | Nguồn | Ground truth | SBOM lỗi |
|---|---|---|---|
| A‑npm (40) | Repo GitHub ≥1000★, có `package-lock.json`, commit cố định | Mọi package trong lockfile (version, integrity) | Manifest‑only: phụ thuộc trực tiếp + range (như GitHub dependency graph / Syft khi không có lockfile) |
| A‑PyPI (40) | Repo GitHub có `uv.lock`/`poetry.lock` + `pyproject.toml` | Mọi package trong lockfile | Manifest‑only |
| A‑Maven (32) | 19 artifact Apache/Eclipse trên Maven Central công bố `*-cyclonedx.json` | SBOM do cyclonedx‑maven‑plugin sinh khi build | `pom.xml` đã phát hành: `${property}` chưa resolve, version do parent quản lý bị thiếu |
| B‑container (12) | Image Debian 12 / Alpine 3.17–3.18 phổ biến, pin digest | Syft v1.18.1 (CycloneDX) | Suy giảm có kiểm soát (medium/heavy, 2 seed) |
| C‑degraded | Ground truth tập A | — | 9 toán tử suy giảm mô phỏng lỗi thật (bỏ version, range hoá, bỏ PURL, đổi tên, bỏ groupId, bỏ distro, bỏ component, bỏ license/hash) ở 3 mức |
| H‑hold‑out (24) | 12 repo npm + 12 repo PyPI: các repo *kế tiếp* trong cùng danh sách tìm kiếm của tập A, thu sau khi đóng băng v1 | Lockfile | Manifest‑only và suy giảm trung bình/nặng; không dùng để thiết kế hay tinh chỉnh |
| Khảo sát RQ1 | SBOM GitHub dependency graph (SPDX 2.3) của repo phổ biến | — | — |

CSDL lỗ hổng: snapshot OSV ngày 2026‑11‑12 (PyPI, npm, Maven, Debian, Alpine; ~364k bản ghi), matcher offline tự viết
(ECOSYSTEM/SEMVER ranges, so sánh version PEP 440 / semver / Maven / dpkg / apk), khử trùng lặp theo alias CVE/GHSA.
Matcher được đối chiếu với osv‑scanner 2.7.1 trên 30 SBOM test: khớp 100% trên các advisory có trong snapshot (§6.9).

## 5. Thiết kế thí nghiệm

* **Baseline**: B0 (giữ nguyên), B1‑latest / B1‑ts (heuristic: chuẩn hoá tên, tra registry, chọn version mới nhất thoả range,
  có/không tôn trọng timestamp), B2 (re‑resolve bằng chính package manager tại timestamp: `npm --before`, `uv --exclude-newer`;
  Maven: đồ thị deps.dev của artifact gốc), B3 (LLM zero‑shot, không tool), B4 (ReAct agent tổng quát, cùng bộ tool, không
  temporal model/VUG/verifier).
* **VERA**: VERA‑noLLM (chỉ phần ký hiệu) và VERA@model; ablation −temporal, −anchor, −co‑constraint, −graph, −verifier, −VUG;
  đường cong ngân sách (RQ5); so sánh model: Claude Opus 5, Qwen3.6‑35B‑A3B, Qwen3.5‑122B‑A10B, Qwen3.5‑35B‑A3B (Qwen chạy
  chế độ không‑thinking để đồng nhất với Claude không bật extended thinking).
* **VERA v2**: VERA2‑noLLM và VERA2@model (tag `VERA2…` trong runner; tag `VERA…` luôn là v1 và các run v1 không bị ghi
  đè); ablation −closure, −release‑train, −timestamp‑root, +locktime, +dedupe, +đề xuất LLM. Tập con LLM trên suy giảm nặng
  được mở rộng từ 8 lên 16 mẫu/ecosystem (n = 48) cho v1, v2 và B3.
* **Chia dữ liệu**: dev (25% theo hash tên repo, 34 SBOM) chỉ dùng tinh chỉnh `(μ, w)` và chọn thành phần/tham số của v2;
  tập test chỉ được chạy sau khi đóng băng; tập hold‑out H là phép thử độc lập cho so sánh v1–v2 (§6.8).
  Phương pháp ký hiệu chạy trên toàn bộ test; phương pháp dùng LLM chạy trên tập con phân tầng (giới hạn chi phí), ghi rõ `n`.
* **Metric**: precision/recall/F1 phát hiện lỗ hổng (cặp component–lỗ hổng, ngưỡng P≥0.5), recall có trọng số CVSS,
  recall lỗ hổng High/Critical, Brier score; F1 component (theo định danh) và component@version; độ chính xác version; tỉ lệ
  sửa đúng trên component lỗi; tỉ lệ hallucination (giá trị không tồn tại trên registry); thời gian, số lời gọi LLM, token.
  Kiểm định Wilcoxon cặp và bootstrap 95% CI; hiệu chỉnh Holm–Bonferroni theo họ câu hỏi (`results/table_holm.csv`);
  micro‑F1 gộp toàn bộ lỗ hổng (`results/table_micro.csv`).


## 6. Kết quả

> Mọi số liệu trên **tập test**; nguồn: `results/table_*.csv`, hình trong `figures/`. "n" = số SBOM. Các phương pháp dùng
> LLM được so sánh **theo cặp trên cùng tập mẫu** (`bench/paired_tables.py`); p = kiểm định Wilcoxon cặp trên vuln F1.
> **Lưu ý về phiên bản số liệu:** toàn bộ số lỗ hổng dưới đây đã được chấm lại bằng matcher đã sửa (§6.9). Dự đoán của
> các phương pháp không đổi (2.277 run v1 replay từ cache cho đúng cùng tập component và version); chỉ cách đếm lỗ hổng
> thay đổi. Bảng đối chiếu số cũ – số mới ở §6.9.

### 6.1 RQ1 — SBOM thực tế lỗi đến mức nào và ảnh hưởng ra sao?

| Nguồn | n | Thiếu version | Version là range | Chỉ có phụ thuộc trực tiếp | Component quét được |
|---|---|---|---|---|---|
| GitHub dependency graph — Java | 24 | 12.5% | 55.6% | 50% SBOM | 54.3% |
| GitHub dependency graph — JavaScript | 19 | 0.2% | 32.2% | 21% SBOM | 78.2% |
| GitHub dependency graph — TypeScript | 22 | 0.0% | 30.4% | 18% SBOM | 79.7% |
| GitHub dependency graph — Python | 20 | 23.7% | 27.2% | 50% SBOM | 52.2% |
| Manifest‑only — Maven (tập A) | 32 | 49.6% | 19.4% | 100% | 31.0% |
| Manifest‑only — npm (tập A) | 40 | 0.0% | 80.1% | 100% | 19.9% |
| Manifest‑only — PyPI (tập A) | 40 | 11.0% | 88.7% | 100% | 0.4% |

Quét lỗ hổng trên SBOM manifest‑only so với SBOM chuẩn từ lockfile: **chỉ tìm thấy 45/380 (11.8%) lỗ hổng Maven,
23/1.466 (1.6%) npm và 2/2.661 (0.1%) PyPI**. Kết luận RQ1: version‑là‑range và thiếu transitive là hai lỗi phổ biến và
nghiêm trọng nhất; một "báo cáo sạch" từ SBOM như vậy gần như không có giá trị. (Hình `rq1_defects.png`.)

### 6.2 RQ2 + RQ3 — Khôi phục SBOM lỗi tự nhiên và tác động lên đánh giá lỗ hổng

**Toàn bộ tập test (n = 78), phương pháp không dùng LLM:**

| Phương pháp | vuln P | vuln R | **vuln F1** [95% CI] | R (High/Crit) | F1 comp@version | F1 component | t/SBOM |
|---|---|---|---|---|---|---|---|
| B0 – SBOM lỗi | 0.39 | 0.23 | 0.24 [0.15, 0.33] | 0.04 | 0.09 | 0.39 | — |
| B1‑latest – heuristic | 0.56 | 0.25 | 0.28 [0.19, 0.37] | 0.06 | 0.19 | 0.39 | 0.4 s |
| B1‑ts – heuristic + timestamp | 0.58 | 0.28 | 0.31 [0.22, 0.40] | 0.10 | 0.21 | 0.39 | 0.2 s |
| B2 – re‑resolve (npm `--before`, uv `--exclude-newer`, deps.dev) | 0.66 | 0.44 | 0.43 [0.34, 0.53] | 0.26 | 0.60 | 0.84 | 8.8 s |
| **VERA‑noLLM** (v1 và v2 cho cùng kết quả trên tập này) | **0.74** | **0.68** | **0.60 [0.51, 0.67]** | **0.57** | **0.62** | **0.87** | 2.8 s |

VERA‑noLLM hơn B2 có ý nghĩa thống kê (p = 0.003). Theo ecosystem (vuln F1): Maven **0.86** (B2 0.68, B0 0.48),
npm **0.41** (B2 0.34, B0 0.10), PyPI **0.54** (B2 0.28, B0 0.17). Gộp toàn bộ lỗ hổng (micro): VERA tìm đúng 1.728 trong
3.481 lỗ hổng thật (micro‑F1 0.60), B2 798 (0.35), SBOM gốc 69 (0.04). B2 thất bại một phần trên PyPI vì xung đột
extras/nền tảng (phải dùng fallback) và vì giả định lock được tạo đúng lúc timestamp.

**Cặp mẫu với LLM (n = 36, Qwen3.6‑35B; n = 18, Claude Opus 5):**

| Phương pháp | vuln F1 (Qwen‑subset) | vuln F1 (Opus‑subset) | Hallucination | Token LLM/SBOM | t/SBOM |
|---|---|---|---|---|---|
| B2 | 0.39 | 0.31 | 0% | 0 | 10 s |
| B3 – LLM zero‑shot | 0.25 (Qwen) | 0.29 (Opus) | 4.3% / **13.9%** | 7.7k / 4.1k | 78 s / 26 s |
| VERA‑noLLM | 0.66 | 0.73 | 0% | 0 | 2.7 s |
| VERA@LLM | 0.66 (Qwen) | 0.73 (Opus) | 0% | 53k / 34k | 62 s / 22 s |

p (VERA@Qwen vs B2) = 0.007; (VERA@Qwen vs B3) < 0.001; (VERA@Opus vs B3@Opus) < 0.001. **Trên SBOM lỗi tự nhiên,
LLM agent không cải thiện thêm so với phần ký hiệu** (các task là tinh chỉnh version, agent xác nhận lại mode của phân phối
— 310/310 đề xuất được chấp nhận nhưng không đổi kết luận lỗ hổng). Đây là một kết quả quan trọng cho RQ4: với lỗi
version/transitive, phương pháp ký hiệu có nền tảng tốt là đủ và rẻ hơn ~20 lần. Vì vậy v2 bỏ hẳn các task version của
agent (§3.8): VERA2@Qwen cho cùng vuln F1 0.66 với 0,2 lời gọi LLM/SBOM thay vì 24.

**Ablation của v1 (VERA‑noLLM, n = 78):**

| Biến thể | vuln P | vuln R | vuln F1 | Brier ↓ | F1 comp@ver |
|---|---|---|---|---|---|
| VERA‑noLLM đầy đủ | 0.74 | 0.68 | 0.60 | **0.25** | 0.62 |
| − khôi phục transitive | 0.68 | 0.41 | **0.41** | 0.52 | 0.31 |
| − temporal model (chọn version mới nhất thoả) | 0.70 | 0.53 | 0.50 | 0.56 | 0.59 |
| − declared‑floor anchoring | 0.67 | 0.73 | 0.61 | 0.25 | 0.63 |
| − co‑constraints | 0.73 | 0.68 | 0.59 | 0.24 | 0.62 |

Khôi phục transitive là thành phần quan trọng nhất (−0.18 F1, p < 0.001), tiếp theo là temporal model (−0.09 F1,
p = 0.013, và Brier tệ gấp đôi: nếu luôn chọn version mới nhất, báo cáo "chắc chắn" nhưng sai). Kết quả trung thực:
**anchoring tăng precision (0.67 → 0.74) nhưng giảm recall, F1 không đổi có ý nghĩa** (p = 0.15) — anchoring hữu ích khi
ưu tiên ít báo động giả; **co‑constraints gần như không tác động** (npm/PyPI ít khi có hai phụ thuộc trực tiếp ràng buộc nhau).

### 6.3 SBOM suy giảm có kiểm soát (lỗi định danh) — v1

| Mức suy giảm (n = 78) | B0 | B1‑ts | VERA‑noLLM (v1) | p (VERA vs B1) |
|---|---|---|---|---|
| Nhẹ | 0.85 | **0.89** | 0.86 | 0.67 (n.s.) |
| Trung bình | 0.69 | 0.77 | **0.79** | 0.25 |
| Nặng | 0.39 | 0.54 | **0.63** | < 0.001 |

Ở mức nhẹ heuristic đơn giản ngang/nhỉnh hơn (VERA thêm phân phối xác suất làm giảm precision 0.97 → 0.91). Lợi thế
của VERA tăng theo mức độ hư hỏng.

**So sánh model trên SBOM suy giảm nặng (n = 24 cặp, v1):**

| Phương pháp | vuln P | vuln R | vuln F1 | Maven F1 | Hallucination | Token/SBOM |
|---|---|---|---|---|---|---|
| B1‑ts | 0.83 | 0.44 | 0.51 | 0.44 | 0% | 0 |
| B3@Qwen3.6‑35B (zero‑shot) | 0.46 | 0.78 | 0.48 | 0.54 | **8.3%** | 16k |
| VERA‑noLLM | 0.82 | 0.60 | 0.63 | 0.61 | 0% | 0 |
| VERA@Qwen3.5‑35B | 0.84 | 0.62 | 0.67 | 0.67 | 0% | 71k |
| VERA@Qwen3.6‑35B | 0.84 | 0.62 | 0.67 | 0.67 | 0% | 72k |
| VERA@Qwen3.5‑122B | 0.85 | 0.65 | **0.69** | **0.73** | 0.2% | 76k |

Tập con Opus (n = 18): B1‑ts 0.50 · **B3@Opus 0.62 (P 0.57, R 0.89, hallucination 11.3%)** · VERA‑noLLM 0.66 ·
VERA@Qwen3.6 0.71 · **VERA@Opus 0.74**. Agent cải thiện +0.04 đến +0.08 F1 so với phần ký hiệu, rõ nhất ở Maven (khôi phục
groupId), nhưng với n = 18–24 chênh lệch **ở ngưỡng hoặc chưa đạt ý nghĩa thống kê** (p = 0.05–0.12; không còn ý nghĩa sau
hiệu chỉnh Holm). Đáng chú ý, B3 có recall cao nhất (R High/Crit 0.85 với Opus) và sửa đúng 70% version bị xoá (VERA v1:
58%): LLM tận dụng tri thức "anh em cùng release train" (vd. `@babel/*`, `org.eclipse.jetty:*`) — đổi lại precision thấp
và bịa 1/9 giá trị. Đây là động cơ cho thành phần release‑train của v2 (§6.8).

### 6.4 Container (Debian 12 / Alpine 3.17–3.18) — v1

| Suy giảm | B0 | B1‑ts | VERA‑noLLM | VERA@Qwen3.6‑35B |
|---|---|---|---|---|
| Trung bình (n = 24) | 0.39 | **0.90** | **0.90** | — |
| Nặng (mất toàn bộ distro, n = 24) | 0.07 | 0.47 | 0.48 | **0.65** (p = 0.005) |

Khi mất qualifier `distro`, scanner không chọn được namespace CSDL ⇒ gần như không thấy lỗ hổng OS. Debian khôi phục được
bằng ký hiệu (gói `base-files`); Alpine cần dấu vân tay OSV hoặc LLM. Agent đề xuất 10 distro, **3 bị verifier bác do mâu
thuẫn dấu vân tay OSV**. Ví dụ `postgres:15.4-alpine3.18`: 0 → 36/44 lỗ hổng nhờ agent. Ca thất bại: với
`redis:7.0.12-alpine3.18` verifier **bác nhầm** đề xuất đúng của LLM (dấu vân tay nghiêng về Alpine 3.24) nên vẫn 0/38 —
verifier bảo thủ có cái giá của nó.

### 6.5 RQ4 — AI Agent so với phương pháp truyền thống

| Tiêu chí | Truyền thống (B1, B2) | LLM tổng quát (B3 zero‑shot, B4 ReAct) | VERA (ký hiệu + agent có verifier) |
|---|---|---|---|
| vuln F1, SBOM tự nhiên | 0.31–0.43 | 0.21–0.29 (B4@Qwen 0.25, B4@Opus 0.21) | **0.60–0.73** |
| vuln F1, suy giảm nặng | 0.54 | 0.48–0.62 | **0.67–0.74** (v1), 0.71 (v2@Qwen, n = 48) |
| Hallucination | 0% | 1–14% | **0%** (verifier bác 5% đề xuất định danh) |
| Chi phí / SBOM | ~0 token, 0.2–9 s | 4k–115k token, 26–150 s | 0 token (noLLM, 2–5 s); 34k–76k token khi dùng agent |
| Giải thích được | thấp | thấp (B3), trung bình (B4) | **cao** (mỗi sửa đổi có bằng chứng + confidence) |

ReAct agent tổng quát (B4) dùng cùng bộ tool với VERA nhưng chỉ đạt 0.25 (Qwen, n = 18) và 0.21 (Opus, n = 9) so với
0.73/0.70 của VERA trên cùng mẫu (p = 0.001 / p = 0.008) và tốn gấp 2–2.5 lần token: agent không có thuật toán resolve
nên không thể khôi phục hàng trăm phụ thuộc transitive trong ngân sách tool call. **Kết luận RQ4:** AI agent chỉ hữu ích
khi (i) được đặt **sau** một lõi ký hiệu mạnh, (ii) chỉ được giao các task định danh mà ký hiệu bế tắc, và (iii) bị một
verifier dựa trên registry chặn — khi đó nó cải thiện các lỗi định danh (distro, groupId) mà không bịa giá trị.
Hình `rq4_cost_quality.png`.

Thống kê verifier (mọi run v1): task định danh 694/733 được chấp nhận (bác: ecosystem rỗng 20, thiếu tên 17, package không
tồn tại — vd. `@img/sharp_libvips_darwin_x64` do LLM đổi `-` thành `_`); task version 565/570 (bác: vi phạm range khai báo);
task distro 7/10 (bác: mâu thuẫn dấu vân tay). Ở ngân sách mặc định (20 task), bỏ verifier không làm thay đổi F1 (0.665 và
0.666) vì đề xuất bị bác chủ yếu ở component không có lỗ hổng — verifier là **bảo đảm an toàn**, không phải nguồn tăng điểm.

### 6.6 RQ5 — Hiệu quả ngân sách của VUG (n = 24, suy giảm nặng, Qwen3.6‑35B)

| Ngân sách (task LLM / SBOM) | 0 | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|---|
| FIFO – vuln F1 (lời gọi LLM) | 0.629 | 0.631 (3.3) | 0.631 (5.8) | 0.663 (12.1) | **0.666** (22.8) | 0.665 (32.9) |
| VUG – vuln F1 (lời gọi LLM) | 0.629 | **0.655** (3.1) | **0.664** (5.5) | **0.665** (11.0) | 0.665 (20.8) | 0.665 (31.9) |

VUG đạt mức tối đa với **chưa tới một nửa số lời gọi** (2 task ≈ 5,5 lời gọi LLM so với 4–8 task ≈ 12–23 lời gọi của
FIFO). Mức lợi tuyệt đối nhỏ (+0.02–0.03 F1 ở ngân sách 1–2) vì phần lớn chất lượng đến từ lõi ký hiệu. *Ghi chú quá
trình*: phiên bản đầu của hàm giá trị VUG tra advisory Maven theo `artifactId` trong khi OSV dùng khoá `group:artifact`,
khiến task Maven (tác động lớn nhất) bị xếp cuối và VUG thua FIFO; lỗi được sửa (`vuln.advisories_for_artifact`) và mọi run
phụ thuộc VUG được replay từ cache.

### 6.7 Độ hiệu chỉnh của báo cáo lỗ hổng xác suất

| Xác suất dự đoán (trung bình bin) | 0.08 | 0.29 | 0.49 | 0.68 | 0.90 | 1.00 |
|---|---|---|---|---|---|---|
| Tỉ lệ đúng thực tế | 0.17 | 0.42 | 0.60 | 0.65 | 0.88 | 0.83 |
| Số phát hiện | 1.185 | 458 | 134 | 78 | 17 | 482 |

Xác suất khá sát thực tế ở vùng giữa; mô hình hơi **thiếu tự tin** ở xác suất thấp (tầng *possible* vẫn chứa 17–42% lỗ
hổng thật — không nên bỏ qua) và hơi quá tự tin ở tầng *confirmed* (83%: sai chủ yếu do transitive được thêm nhầm phiên bản).
Trên SBOM tự nhiên v2 cho cùng đường hiệu chỉnh (`table_calibration_v2.csv`).

### 6.8 VERA v2 — kết quả, ablation và ba kết quả âm tính

v2 thêm ba thành phần mặc định (closure, release‑train, timestamp từ ngày phát hành của root) và ba thành phần **tuỳ chọn**
không vượt qua cổng chọn trên tập dev (suy luận thời điểm lock, npm dedupe, LLM đề xuất version). Tham số chỉ được chọn
trên dev (`results/tuning_dev_v2.csv`); tập test chỉ được chạy sau khi đóng băng. Vì v2 được thiết kế từ phân tích lỗi của
v1 **trên tập test**, chúng tôi thu thêm **tập hold‑out H** (12 repo npm + 12 repo PyPI — các repo kế tiếp trong cùng danh
sách tìm kiếm, thu sau khi đóng băng v1) làm phép thử độc lập.

**v1 so với v2, cùng mẫu (vuln F1; `results/table_v1_vs_v2.csv`, hình `v1_vs_v2.png`):**

| Kịch bản | n | v1 | v2 | Δ | p | R lỗ hổng v1 → v2 | F1 component v1 → v2 |
|---|---|---|---|---|---|---|---|
| Tự nhiên (test) | 78 | 0.595 | 0.595 | 0 | — | 0.68 → 0.68 | 0.87 → 0.87 |
| Suy giảm nhẹ (test) | 78 | 0.860 | 0.853 | −0.007 | 0.64 | 0.88 → 0.93 | 0.95 → 0.93 |
| Suy giảm trung bình (test) | 78 | 0.785 | 0.785 | 0 | 0.17 | 0.79 → 0.87 | 0.89 → 0.90 |
| **Suy giảm nặng (test)** | 78 | 0.631 | **0.646** | +0.015 | 0.032 | 0.60 → 0.72 | 0.77 → 0.85 |
| Container – trung bình | 24 | 0.900 | 0.907 | +0.008 | 0.12 | 0.85 → 0.87 | 0.92 → 0.92 |
| **Container – nặng** | 24 | 0.479 | **0.513** | +0.034 | 0.012 | 0.40 → 0.45 | 0.80 → 0.84 |
| Hold‑out – tự nhiên | 24 | 0.583 | 0.583 | 0 | — | 0.58 → 0.58 | 0.93 → 0.93 |
| Hold‑out – trung bình | 24 | 0.765 | 0.770 | +0.006 | 0.12 | 0.77 → 0.83 | 0.91 → 0.96 |
| **Hold‑out – nặng** | 24 | 0.635 | **0.704** | +0.069 | 0.007 | 0.54 → 0.71 | 0.78 → 0.91 |
| **Suy giảm nặng, có agent (Qwen3.6)** | 48 | 0.667 | **0.707** | +0.040 | 0.046 | 0.66 → 0.80 | 0.83 → 0.88 |
| Container nặng, có agent (Qwen3.6) | 24 | 0.653 | 0.673 | +0.019 | 0.017 | 0.58 → 0.61 | 0.81 → 0.84 |

Đọc bảng một cách thận trọng:
* **v2 không thay đổi gì trên SBOM lỗi tự nhiên** (test lẫn hold‑out). Các thành phần mới nhắm vào SBOM bị mất component
  và version, không phải SBOM manifest‑only.
* **Trên SBOM suy giảm nặng v2 tốt hơn ở cả ba tập độc lập** (test +0.015, hold‑out +0.069, container +0.034, có agent
  +0.040; p < 0.05 chưa hiệu chỉnh). Sau hiệu chỉnh Holm trong họ 9 phép so sánh của v2 (`table_holm.csv`), **không phép so
  sánh v2–v1 nào còn dưới 0.05** (nhỏ nhất: hold‑out nặng, p = 0.057); chỉ VERA2@Qwen so với B3 còn ý nghĩa (p = 0.008).
  Kết luận là *cải thiện nhất quán nhưng nhỏ*, không phải bước nhảy.
* Cái được chính của v2 là **độ đầy đủ**: recall lỗ hổng 0.60 → 0.72, recall High/Critical 0.47 → 0.63, F1 component
  0.77 → 0.85, F1 comp@version 0.59 → 0.65 và Brier 0.30 → 0.24 trên suy giảm nặng; cái mất là precision (0.83 → 0.76):
  component được tìm lại có version chưa chắc chắn nên sinh thêm báo động giả. Gộp toàn bộ lỗ hổng, micro‑F1 0.63 → 0.67.
* Ở mức suy giảm nhẹ v2 **không giúp** (−0.007, F1 component 0.95 → 0.93): khi chỉ mất 5% component, số component closure
  thêm nhầm ngang với số nó tìm lại đúng.
* Tập hold‑out tự nhiên xác nhận kết quả của v1 trên dữ liệu chưa từng thấy: VERA 0.58 (test: 0.60), B2 0.41 (0.43),
  B1‑ts 0.19 (0.31), SBOM gốc 0.10 (0.24).

**So sánh có LLM trên suy giảm nặng, mở rộng lên n = 48 (16 mẫu/ecosystem):**

| Phương pháp | vuln P | vuln R | vuln F1 [95% CI] | R High/Crit | Hallucination | Lời gọi LLM/SBOM | p vs VERA2@Qwen |
|---|---|---|---|---|---|---|---|
| B1‑ts | 0.81 | 0.51 | 0.57 [0.45, 0.68] | 0.37 | 0% | 0 | 0.003 |
| B3@Qwen3.6 (zero‑shot) | 0.48 | 0.76 | 0.49 [0.38, 0.60] | 0.60 | **7.5%** | 3.5 | 0.001 |
| VERA‑noLLM (v1) | 0.79 | 0.63 | 0.63 [0.52, 0.74] | 0.49 | 0% | 0 | 0.016 |
| VERA@Qwen3.6 (v1) | 0.83 | 0.66 | 0.67 [0.56, 0.76] | 0.54 | 0% | 32.5 | 0.046 |
| VERA2‑noLLM | 0.77 | 0.76 | 0.67 [0.57, 0.76] | 0.65 | 0% | 0 | — (khác ở < 5 mẫu) |
| **VERA2@Qwen3.6** | 0.77 | **0.80** | **0.71 [0.61, 0.80]** | **0.71** | 0% | 24.6 | — |
| VERA2 + đề xuất LLM (tuỳ chọn) | 0.77 | 0.79 | 0.70 [0.60, 0.79] | 0.69 | 0% | 26.1 | 0.16 |

Với n = 48, VERA2@Qwen hơn B3 (p = 0.001, còn ý nghĩa sau Holm) và đạt recall ngang B3 (0.80 so với 0.76) **mà không bịa
giá trị nào**. Phần ký hiệu của v2 (0 token) ngang với v1 có agent (0.67), tức closure + release‑train thay được ~33 lời
gọi LLM/SBOM. Agent vẫn thêm +0.04 (Maven 0.77 → 0.85 nhờ khôi phục groupId) nhưng chỉ thay đổi kết quả ở dưới 5 SBOM nên
không kiểm định được.

**Ablation của v2 (test, n = 78; p so với VERA2‑noLLM):**

| Biến thể | Tự nhiên | Trung bình | Nặng | Nhận xét (suy giảm nặng) |
|---|---|---|---|---|
| VERA2‑noLLM (mặc định) | 0.595 | 0.785 | 0.646 | |
| − closure | — | 0.796 (p = 0.27) | 0.658 (p = 0.20) | R 0.72 → 0.63, R High/Crit 0.63 → 0.48, F1 component 0.85 → 0.77, Brier 0.24 → 0.28 |
| − release‑train | 0.595 | 0.774 (p = 0.06) | 0.639 (p = 0.03) | F1 comp@version 0.65 → 0.63 |
| − timestamp từ root | — | 0.784 | 0.629 | Maven 0.78 → 0.72 (26/32 SBOM Maven không có timestamp) |
| + suy luận thời điểm lock (tuỳ chọn) | 0.615 (p = 0.06) | 0.816 (p = 0.04) | 0.664 (p = 0.20) | PyPI 0.58 → 0.65 |
| + npm dedupe (tuỳ chọn) | 0.596 (p = 0.65) | — | — | |

* **Closure** là thành phần quyết định độ đầy đủ nhưng *không* tăng vuln F1 trên test (đổi precision lấy recall); trên
  hold‑out nặng nó là nguồn của toàn bộ mức tăng (bỏ closure: 0.704 → 0.637, p = 0.010). Luật closure gần như chính xác
  trên ground truth chưa suy giảm của dev: thêm nhầm 0.08% component npm, 0.27% PyPI (marker Linux), nhưng **7% với Maven**
  (phụ thuộc optional/provided) — trên Maven precision micro giảm mạnh (0.99 → 0.57).
* **Kết quả âm tính 1 — suy luận thời điểm lock.** Thay vì giả định mỗi component một cách độc lập, suy ra phân phối thời
  điểm lock từ các component còn version (`vera/locktime.py`). Bằng chứng **trái chiều qua ba tập**: dev giảm vuln F1
  (0.757 → 0.699–0.745) dù tăng F1 comp@version (+0.02); test tăng ở cả ba kịch bản (+0.02 đến +0.03); hold‑out tự nhiên
  giảm (0.583 → 0.525, p = 0.016), hold‑out trung bình tăng (0.770 → 0.807, p = 0.04), hold‑out nặng không đổi. Lý do nó có
  thể làm xấu đi: các package hay có advisory phát hành rất dày (trung vị tuổi version 146 ngày so với 307 ngày ở package
  khác trên PyPI), nên một phân phối thời gian rộng làm xác suất từng lỗ hổng tụt dưới ngưỡng 0.5. Thành phần này **không
  được bật mặc định**; nếu chọn theo số test thì đã là chọn tham số trên tập test.
* **Kết quả âm tính 2 — LLM đề xuất version có kiểm chứng.** Một lời gọi/lô 60 component, đề xuất chỉ được áp dụng nếu tồn
  tại trên registry, thoả range, phát hành trước timestamp và nằm trong tập ứng viên. Trên test (n = 48): 2.299 đề xuất,
  95.3% qua verifier, nhưng **chỉ 46.9% đề xuất đã qua kiểm chứng là đúng**; 87 lần sửa sai thành đúng và 98 lần sửa đúng
  thành sai; vuln F1 0.707 → 0.700. Trên dev kết quả tương tự (0.777 → 0.739). *Verifier loại được giá trị bịa (0%
  hallucination) nhưng không thể biến một version có thật thành version đúng* — và các version cuối 2026 nằm ngoài tri thức
  huấn luyện của model. Verifier cũng bác nhầm 36/109 đề xuất đúng.
* **Kết quả âm tính 3 — npm dedupe**: không tác động đo được (0.595 → 0.596).

### 6.9 Đối chiếu matcher lỗ hổng với osv‑scanner, và việc chấm lại v1

Mọi con số lỗ hổng trong báo cáo đến từ matcher offline tự viết (`vera/vuln.py`). `bench/osv_agreement.py` quét ground truth
của 30 SBOM test (10/ecosystem) bằng **osv‑scanner 2.7.1** (image Docker chính thức) và so tập cặp (component, lỗ hổng).

| | Trước khi sửa | Sau khi sửa |
|---|---|---|
| Phát hiện của VERA được osv‑scanner xác nhận | 1.052 / 1.088 (96.7%) | **1.052 / 1.052 (100%)** |
| — riêng Maven | 73 / 91 (80.2%) | 73 / 73 (100%) |
| Phát hiện của osv‑scanner mà VERA không có | — | 64, **toàn bộ** là advisory công bố sau snapshot 12/11 của VERA |
| Độ khớp khi giới hạn trong cùng snapshot | — | recall 100%, Jaccard 1.00 |

Việc đối chiếu phát hiện **một lỗi trong matcher của v1**: khi một advisory liệt kê nhiều package, matcher áp dải version
của *mọi* package trong advisory lên package đang xét. Ví dụ `netty-codec-http 4.2.17` bị gán CVE‑2019‑20444 (đã vá từ
4.1.44) vì advisory còn liệt kê `org.jboss.netty:netty` không có bản vá. Lỗi nằm ở khâu chấm điểm (áp dụng như nhau cho
ground truth và mọi phương pháp), đã được sửa (`vulns_for(strict=True)`), có unit test, và **toàn bộ 2.277 run v1 được
chấm lại** bằng cách replay từ cache: cả 2.277 run cho đúng cùng tập component/version như trước, chỉ số lỗ hổng thay đổi.
Hành vi nội bộ của v1 (thứ tự task VUG, tool `osv_lookup`) giữ matcher cũ để các hội thoại LLM đã cache replay được.

| Số liệu chính (test) | Matcher cũ | Đã sửa |
|---|---|---|
| Lỗ hổng thật trong 78 SBOM test | 3.572 | 3.481 |
| vuln F1 tự nhiên: B0 / B1‑ts / B2 / VERA‑noLLM | 0.17 / 0.29 / 0.49 / 0.63 | 0.24 / 0.31 / 0.43 / 0.60 |
| Recall High/Critical của VERA‑noLLM | 0.66 | 0.57 |
| Suy giảm nặng: B1‑ts / VERA‑noLLM | 0.54 / 0.63 | 0.54 / 0.63 |
| Container nặng: VERA‑noLLM / VERA@Qwen | 0.47 / 0.66 | 0.48 / 0.65 |

Thứ hạng các phương pháp và mọi kết luận định tính giữ nguyên; khoảng cách VERA – B2 trên SBOM tự nhiên thậm chí rõ hơn
(p = 0.006 → 0.003). Con số tiêu đề đổi từ "0.17 → 0.63" thành "0.24 → 0.60".

Cũng trong quá trình này phát hiện một **lỗi tái lập** của v1: 26/32 SBOM Maven không có timestamp, khi đó temporal model
dùng giờ hệ thống làm mốc nên kết quả trôi theo ngày chạy (và một số hội thoại LLM không replay được sau vài ngày). Nay
mốc là ngày snapshot OSV (v1) hoặc ngày phát hành của artifact gốc (v2).

## 7. Thảo luận

* **Tại sao lõi ký hiệu thắng?** Lỗi chiếm ưu thế trong SBOM thực tế là *range* và *thiếu transitive* — đây là bài toán
  resolve có cấu trúc, giải được bằng dữ liệu registry + mô hình thời gian, không cần "hiểu ngôn ngữ".
* **Khi nào LLM có giá trị?** Lỗi định danh cần tri thức thế giới không có API tra cứu: groupId Maven bị mất (Maven Central
  search không truy cập được), release Alpine, tên package bị biến dạng. LLM **không** có giá trị khi đoán version: ngay cả
  khi mọi đề xuất đều được kiểm chứng trên registry, chúng vẫn kém lựa chọn của mô hình thời gian (§6.8).
* **Báo cáo xác suất thay đổi cách dùng scanner:** thay vì "không có lỗ hổng" (sai) hoặc liệt kê mọi lỗ hổng của mọi
  version trong range (báo động giả), người phân tích nhận được danh sách xếp hạng theo xác suất.
* **Bài học từ v2:** (i) tính đóng của đồ thị phụ thuộc là bằng chứng gần như chắc chắn về *sự tồn tại* của component,
  nhưng version của component tìm lại vẫn bất định — độ đầy đủ tăng nhiều hơn F1; (ii) một tập dev 34 SBOM quá nhỏ để chọn
  thành phần có tác động ±0.03: vuln F1 của một SBOM có thể đổi 0.7 chỉ vì một package nhiều advisory lệch một bản vá;
  (iii) đối chiếu với một công cụ tham chiếu độc lập tìm ra lỗi mà unit test và kiểm tra nội bộ bỏ sót.

## 8. Hạn chế và các mối đe doạ tính hợp lệ

1. **Ground truth**: lockfile phản ánh trạng thái tại commit, không phải runtime; truth container là Syft (đo khả năng khôi
   phục thông tin bị mất so với Syft, không đo độ đầy đủ tuyệt đối).
2. **Kích thước mẫu cho LLM**: 18–48 SBOM/phương pháp do chi phí; chênh lệch agent vs không agent trên suy giảm nặng chỉ
   xuất hiện ở vài SBOM và không còn ý nghĩa sau hiệu chỉnh Holm.
3. **v2 được thiết kế từ phân tích lỗi trên tập test** nên so sánh v1–v2 trên test có thể lạc quan; tập hold‑out H (24 repo)
   giảm thiểu nhưng nhỏ và không có Maven. Mức cải thiện của v2 nhỏ và không sống sót qua hiệu chỉnh đa kiểm định.
4. **Tập dev nhỏ (34 SBOM)**: lựa chọn thành phần trên dev không ổn định — suy luận thời điểm lock bị loại trên dev nhưng lại
   tăng điểm trên test; chúng tôi báo cáo cả hai thay vì chọn lại.
5. **Tham số `(μ, w)` của v1 được chọn trước khi sửa matcher**; chúng không được chọn lại.
6. **Nhiễm dữ liệu huấn luyện**: LLM có thể đã thấy lockfile của repo nổi tiếng (có lợi cho B3); commit được pin ở 11/2026.
7. **Cấu hình model**: mọi model chạy *không* suy luận mở rộng (thinking) để đồng nhất và giới hạn chi phí; khi bật, prompt
   dài của B3 làm cạn token trước khi trả lời. Đề xuất version (§6.8) chỉ thử với Qwen3.6‑35B.
8. **Closure trên Maven** thêm nhầm phụ thuộc optional/provided (7% trên dev) và làm giảm precision; ở mức suy giảm nhẹ
   closure không có lợi.
9. **Verifier bảo thủ**: bác nhầm đề xuất đúng (distro của `redis:7.0.12-alpine3.18`; 36/109 đề xuất version bị bác là đúng).
10. **Matcher**: khớp 100% với osv‑scanner trên 30 SBOM kiểm tra (PyPI/npm/Maven), chưa đối chiếu cho Debian/Alpine;
    snapshot OSV cố định ngày 12/11/2026 nên thiếu advisory công bố sau đó.
11. **Phạm vi**: PyPI/npm/Maven/Debian/Alpine; chưa xử lý reachability (FP do mã không được gọi).
12. **Một số chi tiết đo**: 1 run B4@Qwen bị chạy trùng giữa hai luồng nên lần replay gọi lại LLM (kết quả replay được giữ);
    metric hallucination được làm chặt sau khi phát hiện danh sách version của deps.dev cập nhật chậm hơn endpoint chi tiết.
    Ví dụ `redis … 0 → 53/53` trong bản báo cáo trước đến từ một lần chạy thử, không có trong các run chính thức, và đã
    được thay bằng ví dụ `postgres` (§6.4).

## 9. Đóng góp

1. **C1 – SBOM‑RepairBench**: 112 cặp (SBOM lỗi tự nhiên, SBOM chuẩn) thật cho npm/PyPI/Maven + 12 container + tập
   hold‑out 24 repo + khảo sát 85 SBOM GitHub + 9 toán tử suy giảm + snapshot OSV cố định; toàn bộ HTTP/LLM được cache để
   tái lập; matcher lỗ hổng được đối chiếu với osv‑scanner (khớp 100% trong cùng snapshot).
2. **C2 – Phương pháp VERA**: temporal resolver model dạng đóng; declared‑floor anchoring với mô hình hỗn hợp; khôi phục
   transitive resolve lại theo thời điểm SBOM; dấu vân tay bản phát hành OS từ CSDL lỗ hổng; VUG; agent có verifier;
   báo cáo lỗ hổng xác suất; (v2) khôi phục component bị xoá bằng tính đóng của đồ thị phụ thuộc và bằng chứng release‑train.
3. **C3 – Bằng chứng thực nghiệm**: SBOM lỗi làm mất 88–99.9% lỗ hổng; VERA nâng vuln F1 từ 0.24 lên 0.60 trên toàn bộ tập
   test (và 0.10 → 0.58 trên 24 repo hold‑out), hơn re‑resolve bằng package manager (p = 0.003); AI agent tổng quát không hơn
   heuristic đơn giản (0.21–0.29 so với 0.31) và bịa 1–14% giá trị; agent có verifier cải thiện lỗi định danh với 0%
   hallucination; VUG đạt mức tối đa với chưa tới nửa số lời gọi; v2 tăng recall lỗ hổng trên SBOM suy giảm nặng từ 0.60 lên
   0.72 (vuln F1 +0.02 đến +0.07 trên ba tập độc lập).
4. **C4 – Ba kết quả âm tính có số liệu**: LLM đề xuất version dù được kiểm chứng vẫn kém mô hình thời gian; suy luận thời
   điểm lock chung không ổn định qua các tập; npm dedupe không có tác động.
5. **C5 – PoC**: thư viện + CLI + UI Streamlit (chẩn đoán, khôi phục có bằng chứng, lỗ hổng trước/sau, đồ thị phụ thuộc tương
   tác, agent trace, bật/tắt từng thành phần v1/v2, kết quả thí nghiệm).

## 10. Tái lập

```bash
bench/run_all.sh                       # thí nghiệm v1 (cache: data/cache/*.sqlite)
bench/run_all.sh v2                    # thí nghiệm v2: test, hold-out, ablation, LLM n = 48
python -m bench.tune v2 base siblings dedupe locktime closure alpha   # chọn thành phần v2 trên dev
python -m bench.reevaluate             # replay + chấm lại mọi run   (--check: chỉ so sánh, không ghi)
python -m bench.paired_tables          # bảng so sánh cặp + Wilcoxon + hình (v1 và v2)
python -m bench.significance           # micro-F1 + hiệu chỉnh Holm
python -m bench.osv_agreement          # đối chiếu matcher với osv-scanner (cần Docker)
python -m bench.analysis rq1 main degraded ablation budget calibration
python -m pytest -q                    # 39 unit test, offline
streamlit run app/streamlit_app.py
```

## Tài liệu tham khảo

1. B. Xia, T. Bi, Z. Xing, Q. Lu, L. Zhu. *An Empirical Study on Software Bill of Materials: Where We Stand and the Road Ahead.* ICSE 2023, pp. 2630–2642. doi:10.1109/ICSE48619.2023.00219
2. T. Stalnaker, N. Wintersgill, O. Chaparro, M. Di Penta, D. M. German, D. Poshyvanyk. *BOMs Away! Inside the Minds of Stakeholders: A Comprehensive Study of Bills of Materials for Software Systems.* ICSE 2024. doi:10.1145/3597503.3623347
3. E. O'Donoghue, B. Boles, C. Izurieta, A. M. Reinhold. *Impacts of Software Bill of Materials (SBOM) Generation on Vulnerability Detection.* ACM SCORED 2024, pp. 67–76.
4. L. Zhou, M. Dacier, C. Konstantinou. *A Reality Check on SBOM-based Vulnerability Management: An Empirical Study and A Path Forward.* arXiv:2511.20313.
5. Y. Gamage, N. Gonzalez Fernandez, M. Monperrus, B. Baudry. *Software Bills of Materials in Maven Central.* MSR 2025. arXiv:2501.13832.
6. Y. Moriwaki. *sbom-unifier: Integration Framework for Heterogeneous SBOMs.* arXiv:2608.30708.
7. *A Landscape Study of Open Source and Proprietary Tools for Software Bill of Materials (SBOM).* arXiv:2402.11151.
8. *SBOM Generation Tools in the Python Ecosystem: an In-Detail Analysis.* arXiv:2409.1214.
9. *A Large Scale Empirical Analysis on the Adherence Gap between Standards and Tools in SBOM.* arXiv:2601.05622.
10. *Mind the Gap: How SBOM Specification Ambiguities Lead to Divergent Software Bills of Materials.* arXiv:2609.19920.
11. OSV — Open Source Vulnerabilities schema & data (osv.dev); deps.dev API; NTIA, *The Minimum Elements For a Software Bill of Materials* (2021).

