# Khảo sát: SBOM thiếu thông tin và độ tin cậy của kết quả quét lỗ hổng

**Đề tài đề xuất:** *Khi SBOM không đầy đủ, scanner bỏ sót gì? Đo ảnh hưởng của thông tin thiếu lên kết quả phát hiện lỗ hổng
(phạm vi đầu tiên: Java/Maven).*

Hoàng Tấn Phúc · bản khảo sát và đề cương, 27/11/2026 · mọi nguồn được mở và kiểm tra lại ngày 27/11/2026 (xem mục 10).

**Kết quả đo** (323 bản phát hành, 3 scanner, kiểm tra thủ công 80 nhãn): [bao_cao_sbom_thieu_thong_tin.md](bao_cao_sbom_thieu_thong_tin.md).

---

## Tóm tắt

Câu hỏi trung tâm: **khi quét một SBOM, phần nào của kết quả còn đáng tin nếu thông tin đầu vào bị thiếu?**

Một bản phát hành đi qua bốn bước trước khi người dùng nhận được danh sách cảnh báo: *lập danh sách thành phần → scanner đọc
SBOM → đối chiếu advisory → đánh giá ảnh hưởng lên sản phẩm*. Cảnh báo có thể mất ở bất kỳ bước nào, và mỗi bước cần một
cách đo riêng. Khảo sát cho thấy:

1. **Lỗi có thật và có hậu quả.** JBomAudit (NDSS 2025) đối chiếu 25.882 SBOM Java trên Maven Central với JAR tương ứng:
   7.907 SBOM bỏ sót phụ thuộc trực tiếp, 4,97% phụ thuộc bị bỏ sót có lỗ hổng, 507 lỗ hổng bị Dependency-Track bỏ qua.
2. **Ba cơ chế mất cảnh báo đã được chỉ ra riêng lẻ** nhưng chưa được đo cùng nhau trên SBOM công bố: (a) component vắng khỏi
   SBOM (JBomAudit), (b) scanner bỏ qua dữ liệu có sẵn trong file hợp lệ (SVS-TEST, chỉ trên 16 SBOM tự tạo), (c) quy trình
   triage dùng đồ thị thiếu cạnh để loại cảnh báo (*No Edges, No Verdict*).
3. **Khoảng trống cụ thể:** JBomAudit loại khỏi phân tích bảo mật 378.315 trường hợp chỉ so được ở mức tên gói (không xác định
   được phiên bản), tức nhóm *thiếu/sai phiên bản* chưa được đo. Nghiên cứu chỉ dùng một scanner (Dependency-Track) và không tách
   lỗi do dữ liệu khỏi lỗi do scanner. SVS-TEST khuyến nghị scanner nên báo mục nào đã thực sự được tra cứu, nhưng chưa xây và
   chưa đánh giá báo cáo đó.

**Đề tài chốt:** trên SBOM Maven đã công bố, có inventory tham chiếu dựng từ POM đã phát hành và JAR, đo (i) mỗi loại thiếu hụt
làm mất bao nhiêu cảnh báo với từng scanner, (ii) phần mất nằm ở dữ liệu hay ở scanner, (iii) một **báo cáo phạm vi kiểm tra**
(mục nào đã đối chiếu, mục nào chưa và vì sao) phản ánh phần cảnh báo bị mất tốt đến đâu so với điểm đủ trường.

**Khả thi:** có. Repo VERA đã có matcher OSV offline khớp 100% với osv-scanner, bộ thu thập SBOM Maven Central, snapshot OSV
Maven, Syft và osv-scanner trong Docker. Khung lấy mẫu sbom-mc (590 MB) và mẫu vài trăm bản phát hành chạy được trên máy hiện tại
(8 nhân, 7 GB RAM, 133 GB trống). Chỉ bước tuỳ chọn mở dữ liệu gốc khoảng 25 GB của JBomAudit cần Kaggle hoặc VM thuê theo giờ (mục 8).

Đề tài **không phụ thuộc vào việc một thuật toán mới phải thắng**: nếu quy trình đơn giản đã xử lý tốt phần lớn trường hợp, kết
quả đo vẫn chỉ ra loại lỗi nào đáng ưu tiên và vì sao. Thuật toán sửa có mục tiêu (hướng VERA) được bàn sau, dựa trên số liệu đo.

---

## 1. Bài toán và thuật ngữ

### 1.1 Chuỗi xử lý bốn bước

| Bước | Đầu vào → đầu ra | Cảnh báo có thể mất vì |
|---|---|---|
| ① Lập danh sách thành phần (generator) | source/build/artifact → SBOM | thành phần không được liệt kê; sai phạm vi (scope); code được gộp/đổi tên (shading) |
| ② Scanner đọc SBOM | SBOM → danh sách gói có định danh | thiếu purl, purl không chuẩn, thiếu trường version, định dạng lạ → mục bị bỏ qua *âm thầm* |
| ③ Đối chiếu advisory | gói + phiên bản → advisory | thiếu/sai phiên bản, sai groupId/namespace, hệ sinh thái sai; khác biệt cơ sở dữ liệu |
| ④ Đánh giá ảnh hưởng | advisory + ngữ cảnh → giữ / hạ ưu tiên / loại | dùng đồ thị thiếu cạnh để kết luận "không tới được"; VEX dựa trên thông tin thiếu |

### 1.2 Thuật ngữ dùng trong báo cáo

- **SBOM công bố** (*S_pub*): file SBOM mà dự án đăng kèm bản phát hành, ví dụ `artifact-1.2.3-cyclonedx.json` trên Maven Central.
- **Inventory tham chiếu** (*R_ref*): danh sách thành phần dựng độc lập cho **cùng bản phát hành và cùng phạm vi**, từ POM đã
  phát hành (phân giải bằng Maven) và từ bytecode của JAR. Đây là nhãn tham chiếu, không phải "sự thật tuyệt đối" (mục 7.6).
- **Advisory**: bản ghi lỗ hổng trong OSV (gồm GHSA) cho hệ sinh thái Maven, với dải phiên bản bị ảnh hưởng.
- **Cảnh báo**: cặp *(component groupId:artifactId, advisory)* sau khi gộp alias (CVE/GHSA).
- **Cảnh báo bị mất** của scanner *T*: cảnh báo *T* đưa ra trên *R_ref* nhưng không đưa ra trên *S_pub*. So từng scanner với
  chính nó để khác biệt cơ sở dữ liệu giữa các scanner không bị tính nhầm thành lỗi SBOM.
- **Báo cáo phạm vi kiểm tra** (*coverage report*): với từng mục trong SBOM, trạng thái *đã đối chiếu / đối chiếu một phần /
  chưa đối chiếu được / ngoài phạm vi* kèm lý do và bằng chứng cần bổ sung.

---

## 2. Phân loại thiếu hụt và cơ chế mất cảnh báo

Khảo sát cho thấy các công trình dùng nhãn khác nhau cho các hiện tượng khác nhau. Đề tài dùng **hai trục độc lập**: *loại thiếu
hụt* (dữ liệu thiếu gì) và *cơ chế* (vì sao cảnh báo mất). Hai bước được tách riêng:

- **Phân loại** là việc của component: một component được mang **nhiều nhãn cùng lúc**. Ví dụ
  `{"name": "library-a", "version": "UNKNOWN"}` vừa thiếu định danh (D2: không groupId, không purl) vừa thiếu phiên bản (D3).
- **Quy nguyên nhân** là việc của từng cảnh báo bị mất, làm bằng **thí nghiệm sửa**: sửa riêng từng loại và sửa kết hợp, rồi xem
  tổ hợp nào làm cảnh báo xuất hiện lại (mục 2.3). Không ép một cảnh báo vào đúng một loại thiếu hụt khi component của nó có nhiều
  nhãn.

### 2.1 Loại thiếu hụt (so *S_pub* với *R_ref*, theo từng component; một component có thể mang nhiều nhãn)

| Mã | Loại | Định nghĩa thao tác | Tương ứng trong tài liệu |
|---|---|---|---|
| **D0** | Khác phạm vi | khác biệt giải thích được bằng cấu hình scope (test/provided/optional) hoặc giai đoạn mô tả | không phải lỗi; báo cáo riêng |
| **D1** | Vắng component | có trong *R_ref*, không có trong *S_pub* dưới bất kỳ định danh nào | JBomAudit M1/M2 |
| **D2** | Thiếu/sai định danh | có mặt nhưng thiếu groupId hoặc purl, sai groupId, purl không chuẩn, chỉ có CPE, sai hệ sinh thái | SVS-TEST (identifier), MITRE (normalization) |
| **D3** | Thiếu/sai phiên bản | có mặt nhưng phiên bản vắng, giữ chỗ, là dải, khác tham chiếu, hoặc chỉ có ở một trong hai nơi (xem bảng dưới) | JBomAudit loại khỏi phân tích; SVS-TEST (version handling) |
| **D4** | Thiếu cạnh | component có mặt nhưng quan hệ phụ thuộc vắng (mồ côi) | JBomAudit M3; *No Edges, No Verdict* |

**D3 phải tách theo nơi chứa thông tin**, vì cùng hiện tượng "trường `version` trống" có thể là hai vấn đề khác nhau:

| Nhãn con | Tình trạng | Cơ chế nếu mất cảnh báo | Giải pháp |
|---|---|---|---|
| D3-missing | phiên bản không có ở đâu (cả trường `version` lẫn purl trống hoặc là giá trị giữ chỗ `UNKNOWN`, `${...}`) | M-vắng | khôi phục thông tin |
| D3-purlonly | phiên bản chỉ có trong purl, trường `version` trống | M-bỏ qua nếu scanner không đọc purl | chuẩn hoá hoặc sửa scanner |
| D3-fieldonly | phiên bản chỉ có trong trường `version`, purl không có | M-bỏ qua nếu scanner không đọc trường này | chuẩn hoá hoặc sửa scanner |
| D3-range | dải phiên bản | M-vắng (không có phiên bản cụ thể) | khôi phục thông tin |
| D3-wrong | phiên bản cụ thể nhưng khác tham chiếu | M-sai | sửa thông tin |

Nếu chỉ đếm "số trường version bị thiếu", nghiên cứu sẽ gộp D3-missing với D3-purlonly/fieldonly và không phân biệt được việc cần
SBOM tốt hơn với việc chỉ cần sửa scanner.

Ví dụ D3-missing có sẵn trong repo: Syft v1.18.1 ghi `UNKNOWN` cho phiên bản được quản lý ở POM cha khi quét `pom.xml` của các mẫu
Maven (`data/bench/real_tool/maven/`, commit 69d32d4).

### 2.2 Cơ chế mất cảnh báo (theo từng cảnh báo bị mất)

Cơ chế được xác định bằng **bằng chứng về dữ liệu** (dữ liệu vắng, sai, hay có mà không được đọc, so với *R_ref*) cộng với
**bằng chứng can thiệp** (sửa đúng chỗ đó thì kết quả đổi), không dựa vào việc hai loại sai số cùng xuất hiện.

| Mã | Cơ chế | Điều kiện về dữ liệu | Bằng chứng can thiệp |
|---|---|---|---|
| **M-bỏ qua** | Dữ liệu có trong file nhưng scanner không dùng | thông tin cần thiết có trong file, chỉ ở dạng hoặc vị trí khác (D2-purlform, D3-purlonly, D3-fieldonly) | *S_canon* (cùng nội dung thông tin, chỉ chuẩn hoá cách ghi) làm cảnh báo xuất hiện lại |
| **M-vắng** | Dữ liệu cần thiết không có trong file | nhãn thuộc loại vắng: D1, D2 thiếu groupId/purl, D3-missing, D3-range | biến thể sửa loại đó (oracle) làm cảnh báo xuất hiện lại; *S_canon* thì không |
| **M-sai** | Dữ liệu có nhưng sai | nhãn thuộc loại sai: D3-wrong, D2-group (giá trị cụ thể khác *R_ref*) | thay giá trị đúng thì cảnh báo xuất hiện lại |
| **M-triage** | Cảnh báo có nhưng bị loại ở bước ④ do dùng cạnh thiếu | D4 | chỉ đo trên quy trình thực sự dùng cạnh |

**M-sai không đòi hỏi cảnh báo thừa.** Phiên bản sai có thể khớp sang advisory khác (vừa mất vừa thừa), nhưng cũng có thể không có
advisory nào (chỉ mất). Cả hai đều là M-sai. Cảnh báo thừa đi kèm chỉ được báo cáo như một đặc điểm phụ, không dùng để nhận diện.

### 2.3 Quy nguyên nhân khi component mang nhiều nhãn

Mỗi cảnh báo bị mất được thử trên các biến thể sửa: sửa riêng D1, D2, D3, sửa kết hợp D2+D3, và sửa tất cả. D1 loại trừ D2/D3 trên
cùng component (component vắng thì không có định danh hay phiên bản để sửa), nên với một cảnh báo chỉ cần các tổ hợp trên. Kết
quả quy nguyên nhân là một trong các dạng:

| Kết quả | Nghĩa |
|---|---|
| `D2` / `D3` | chỉ sửa loại đó là đủ, sửa loại kia một mình thì không |
| `D2\|D3` | sửa loại nào một mình cũng đủ (hai loại thay thế nhau) |
| `D2&D3` | chỉ sửa cả hai cùng lúc mới đủ (tương tác) |
| `none` | sửa các nhãn của component không làm cảnh báo xuất hiện lại |

Để cộng số cảnh báo theo loại thiếu hụt mà không đếm hai lần, mỗi cảnh báo được chia theo **giá trị Shapley** của từng loại trên
các tổ hợp sửa: tổng phần chia của một cảnh báo khôi phục được bằng 1. Với `D2&D3` hay `D2|D3`, mỗi loại nhận 0,5. Cơ chế của
cảnh báo kết hợp các loại cần sửa, ví dụ `M-vắng+M-sai` khi thiếu groupId và sai phiên bản phải sửa cùng nhau.

Tách **M-vắng** khỏi **M-bỏ qua** là điểm then chốt: với M-vắng, cần SBOM tốt hơn từ bên sản xuất; với M-bỏ qua, chỉ cần sửa
scanner hoặc chuẩn hoá đầu vào. Chưa công trình nào đo tỷ lệ hai nhóm này trên SBOM công bố.

---

## 3. Tổng quan nghiên cứu theo mảng

| Mảng | Công trình đã làm gì (số liệu đã kiểm tra) | Câu hỏi còn mở |
|---|---|---|
| **Thiếu/sai thành phần** | **JBomAudit** (Xiao et al., NDSS 2025): tìm 47.042 SBOM trên Maven Central, đối chiếu 25.882 SBOM với JAR qua tham chiếu lớp trong bytecode. 7.907 SBOM thiếu phụ thuộc trực tiếp (trung bình 6,18/SBOM), 19.404 SBOM liệt kê sai. 14,75% SBOM có phụ thuộc bị thiếu mang lỗ hổng. **Yu et al.** (DSN 2024): so sánh vi phân bốn generator (Trivy, Syft, sbom-tool, GitHub dependency graph), đều bỏ sót phụ thuộc và không nhất quán. **Gamage et al.** (MSR 2025): 14.071 SBOM của 7.290 bản phát hành Maven Central, phần lớn khớp đồ thị phụ thuộc Maven Central nhưng có ca sai lệch lớn. | Loại bỏ sót nào thực sự làm mất advisory, với scanner nào? Khi có cả SBOM, POM và JAR, mỗi nguồn phát hiện thêm gì? |
| **Thiếu/sai định danh, phiên bản** | **MITRE** (04/2026): chuẩn hoá dữ liệu giữa các SBOM là vấn đề thực hành, công cụ sinh SBOM rất không nhất quán. **PIP-sbom** (Benedetti et al., ACNS 2025): cải thiện nhận diện và phân giải phụ thuộc Python, precision và recall trung bình tăng 60% so với công cụ tốt nhất. **OSV Schema**: định nghĩa cách ghi gói và dải phiên bản mà matcher dùng. | Với từng loại thiếu hụt, khi nào scanner vẫn khớp đúng, khi nào bỏ qua mục, khi nào khớp nhầm? JBomAudit để ngỏ toàn bộ nhóm phiên bản. |
| **Thiếu cạnh** | ***No Edges, No Verdict*** (Zięba-Kozarzewski, arXiv 07/2026): 78.612 SBOM từ bộ Wild SBOMs. 52,9% thiếu trường quan hệ phụ thuộc, 61,7% không đủ đồ thị để đánh giá reachability. Trên testbed 18 SBOM, bộ lọc "không có đường dẫn = không tới được" loại 5/14 lỗ hổng đã bị khai thác (có Log4Shell). Đề xuất coi cạnh vắng là *chưa biết* khi đồ thị suy biến. | Ý tưởng "không thấy cạnh thì báo chưa biết" đã có đối chứng rất gần. Còn mở: các loại thiếu hụt khác (D1–D3) làm đổi quyết định ra sao. |
| **Source, build, artifact, runtime khác nhau** | **Hidden Dependencies** (Rasheed et al., arXiv 04/2026): phụ thuộc ở mức code không hiện thành phụ thuộc mức component, component biến thể (clone) không được scanner nhận diện nhất quán. Dùng ca kiểm thử Maven, VEX có thể gây âm tính giả. **Poking Around in the Dark** (Reichmann et al., arXiv 06/2026): phân tích cơ chế đưa component vào phần mềm, năm generator không công cụ nào phủ hết. **SCA-Agent** (Li et al., arXiv 09/2026): agent dựng vết vòng đời component qua Code–Build–Release–Deploy–Runtime, F1 96,69% trên 105 dự án. | Trước khi gọi một mục là "thiếu" phải biết SBOM mô tả giai đoạn nào. Câu hỏi hữu ích: chênh lệch nào thành sai lệch advisory ở **cùng một phạm vi đã xác định**. |
| **Tái dựng phiên bản và phụ thuộc** | **Pinckney et al.** (2023): bộ phân giải npm "du hành thời gian", phân tích semver toàn npm. **CHRONO-RESOLUTION** (Rahman et al., ICSME 2026): bộ dữ liệu phân giải phụ thuộc tại mốc phát hành cho npm, PyPI, crates.io, ghép OSV (**không có Maven**). **sbom-unifier** (Moriwaki, 2026): hợp nhất nhiều SBOM khác nguồn. | Mỗi cách bổ sung có ích gì khi thiếu bằng chứng về đúng bản phát hành? Với Maven, POM đã phát hành là bất biến trên Central nên phân giải lại cho kết quả xác định. |
| **Scanner bỏ qua dữ liệu, kết quả khác nhau** | **O'Donoghue et al.** (SCORED 2024): 1.303 SBOM từ 2.313 Docker image, đổi generator (Syft/Trivy) hoặc định dạng (CycloneDX/SPDX) làm thay đổi số lỗ hổng mà Trivy, Grype, CVE-bin-tool báo. **SVS-TEST** (Rosso et al., SAC 2026): 7 scanner (Bomber, Dependency-Track, dep-scan, Grype, snyk-cli, FOSSA, Vulert) × 16 SBOM tự tạo, nhiều scanner thất bại âm thầm trên đầu vào hợp lệ; Grype và dep-scan cần trường version dù purl đã có phiên bản. **SBOMproof** (Bufalino et al., arXiv 10/2025): container, gói hệ điều hành Linux, các công cụ phần lớn không tương thích ("SBOM confusion"). | Khi báo cáo trống, có biết được **mục nào đã kiểm tra, mục nào chưa và vì sao** không? SVS-TEST khuyến nghị điều này nhưng chưa xây, và chưa đo tần suất trên SBOM công bố. |
| **Khớp advisory và ảnh hưởng lên sản phẩm** | ***A Reality Check*** (Zhou et al., arXiv 11/2025, v2 04/2026): 2.414 repo, lockfile cho SBOM chính xác, nhưng tỷ lệ dương tính giả của scanner 92,0%; phân tích lời gọi hàm loại được 61,9%. **CISA VEX** (2023): trạng thái ảnh hưởng theo sản phẩm. **Vexed by VEX Tools** (Churakova et al., 2025/2026): 7 công cụ VEX cho container nhất quán thấp, khác biệt cơ sở dữ liệu là yếu tố lớn nhất. | Khi thiếu cạnh hoặc thiếu dữ liệu component, bằng chứng nào đủ để giữ, hạ ưu tiên hay loại cảnh báo? Thiếu bằng chứng nên dẫn tới trạng thái *đang điều tra*. |

**Nhánh chất lượng và nguồn gốc SBOM.** *2026 Minimum Elements* (CISA, NSA, FBI và đối tác, 29/07/2026) thay bản NTIA 2021, bổ
sung các trường như *SBOM Generation Context*, tên/phiên bản công cụ, hash và license của component. ENISA (bản nháp 12/2025) nhận
định khả năng tương tác giữa các công cụ chưa được bảo đảm do cách hiểu đặc tả khác nhau. OpenChain (*SBOM Document Quality
Guide*, 03/04/2026) liệt kê tám nhóm vấn đề chất lượng, trong đó có định danh component, phạm vi và quan hệ component. Một file có
thể hợp lệ định dạng, đủ trường tối thiểu, mà vẫn có mục không đối chiếu advisory được. Vì vậy **điểm đủ trường** và **khả năng
phát hiện đúng cảnh báo** phải được đo riêng; đề tài dùng điểm đủ trường làm baseline cho báo cáo phạm vi (mục 7.4).

---

## 4. Bằng chứng thực địa

**Có lỗi thật, có hậu quả trên kết quả quét, theo ba cơ chế khác nhau:**

- *Component vắng.* Trong JBomAudit, SBOM của `flight-sql-jdbc-driver 12.0.0` (Apache Arrow) không liệt kê `logback-classic 1.2.3`,
  dù JAR dùng lớp của thư viện này. Thư viện có một lỗ hổng mức High (CVSS 7,5) và 20 lỗ hổng khác qua phụ thuộc của nó (6 mức
  Critical); Dependency-Track bỏ qua toàn bộ. Đây là cơ chế **M-vắng / D1**.
- *Scanner bỏ qua dữ liệu có sẵn.* SVS-TEST cho thấy Grype và dep-scan không tra cứu component thiếu trường version của
  CycloneDX dù purl có phiên bản, và phần lớn công cụ bỏ qua âm thầm component không có purl. Đây là **M-bỏ qua / D2–D3**, nhưng
  mới đo trên SBOM tự tạo.
- *Triage dùng cạnh thiếu.* *No Edges, No Verdict* cho thấy bộ lọc theo đường dẫn trên đồ thị suy biến loại cả Log4Shell. Đây là
  **M-triage / D4**.

**Có người dùng thật ở phía bên nhận.** Pilot NTIA ngành y tế (10/2019): bệnh viện nhập SBOM từ nhà sản xuất thiết bị, đối chiếu
với NVD. Báo cáo ghi nhận SBOM không có trạng thái bản vá, độ đầy đủ được chấp nhận "nguyên trạng", và các bệnh viện đều thấy thiếu
quy trình kiểm chứng độ chính xác và đầy đủ. Tài liệu công khai chưa cho phép ước lượng bao thường xuyên đội bảo mật vừa nhận SBOM
thiếu vừa không có artifact để kiểm chứng. Vì vậy đề tài phải đứng vững **cả khi người đánh giá lấy được artifact để đối chứng**:
với thư viện trên Maven Central, bên nhận luôn tải được POM và JAR, nên báo cáo phạm vi được phép dùng chúng.

**Giới hạn của bằng chứng.** Các con số trên đến từ tập dữ liệu và ca cụ thể (Maven Central, Wild SBOMs, testbed nhỏ, một pilot
với vài cơ sở y tế). Không suy rộng thành tỷ lệ của toàn ngành.

---

## 5. Khoảng trống so với các công trình gần nhất

| Công trình | Đã làm | Chưa làm (phần đề tài nhắm tới) |
|---|---|---|
| JBomAudit | SBOM vs JAR trên Maven; Δ cảnh báo khi thêm phụ thuộc thiếu, dùng Dependency-Track | loại khỏi phân tích bảo mật 378.315 ca chỉ so được ở mức tên gói (không đo D3); một scanner; không tách M-vắng/M-bỏ qua; nhãn *undetermined* bị loại khỏi đo đạc chứ không được đánh giá như một tín hiệu |
| SVS-TEST | 16 SBOM tự tạo, 7 scanner, phát hiện thất bại âm thầm | không đo tần suất trên SBOM công bố có tham chiếu; báo cáo "component nào đã được dùng để tra cứu" chỉ là khuyến nghị |
| *No Edges, No Verdict* | 78K SBOM, cạnh thiếu, đề xuất *chưa biết* | chỉ trục cạnh (D4); không có inventory tham chiếu theo bản phát hành |
| Gamage et al. / Kishimoto et al. | dữ liệu SBOM Maven Central (14.071 SBOM) / 46 SBOM Java hiệu chỉnh tay | không đo tác động lên cảnh báo |
| O'Donoghue et al. | đổi generator/định dạng làm đổi kết quả quét | container; không có nhãn tham chiếu theo component, không quy nguyên nhân |

**Phát biểu khoảng trống:** chưa có nghiên cứu nào, trên SBOM đã công bố có inventory tham chiếu cùng phạm vi, **tách phần cảnh
báo bị mất theo loại thiếu hụt và theo cơ chế (dữ liệu hay scanner) trên nhiều scanner**, rồi **đánh giá một báo cáo phạm vi kiểm
tra** dựa trên phần mất đo được.

---

## 6. So sánh các hướng đề tài

| Hướng | Đánh giá |
|---|---|
| **Đo thiếu hụt làm mất cảnh báo + báo cáo phần chưa kiểm tra được** | **Ưu tiên cao nhất.** Có lỗi thật, dữ liệu công khai, đầu ra người dùng hiểu được. Rủi ro trùng SVS-TEST nếu chỉ tạo file lỗi rồi đếm scanner nào bỏ sót. Khác biệt: SBOM công bố có tham chiếu, quy nguyên nhân từng bước, đánh giá báo cáo phạm vi bằng phần mất thật. |
| **Sửa có mục tiêu các trường làm mất cảnh báo** | Đáng làm nếu muốn xây công cụ; đây là chỗ VERA nối vào. Giới hạn một dạng đầu vào (ví dụ phiên bản giữ chỗ trong Maven), đo riêng phần cải thiện do sửa định danh và do sửa phiên bản. **Nên làm sau**, khi đã biết loại lỗi nào đáng sửa. |
| **Điều tra chênh lệch SBOM–JAR** | Có ca thật nhưng khó hơn; JBomAudit đã làm phần phát hiện. Chỉ đáng làm nếu thu hẹp vào chênh lệch đổi kết quả advisory. Đề tài chốt dùng JAR làm một lớp của inventory tham chiếu. |
| **Triage khi thiếu cạnh hoặc VEX** | Đối chứng rất gần là *No Edges, No Verdict*. Đề tài chốt chỉ giữ một câu hỏi phụ (RQ3) cho quy trình thực sự dùng cạnh. |
| **Khôi phục toàn bộ SBOM bằng agent** | **Ưu tiên thấp.** Khó gắn với một nhãn đúng duy nhất, trùng nhiều với phân giải lịch sử, SCA đa nguồn và SCA-Agent. |

---

## 7. Đề tài chốt và thiết kế nghiên cứu

### 7.1 Câu hỏi nghiên cứu

- **RQ1 – Mức độ.** Trên SBOM Maven đã công bố, mỗi loại thiếu hụt D1–D4 xuất hiện bao nhiêu và làm mất bao nhiêu cảnh báo so
  với inventory tham chiếu, với từng scanner?
- **RQ2 – Cơ chế.** Trong các cảnh báo bị mất, bao nhiêu do dữ liệu vắng (M-vắng), bao nhiêu do scanner không dùng dữ liệu có sẵn
  (M-bỏ qua), bao nhiêu do dữ liệu sai (M-sai)? Khi component mang nhiều nhãn, loại nào hoặc tổ hợp nào phải sửa?
- **RQ3 – Cạnh (phạm vi hẹp).** Với quy trình có dùng cạnh (lọc theo đường dẫn, phân loại trực tiếp/bắc cầu), thiếu cạnh làm đổi
  bao nhiêu quyết định? Chỉ đo trên quy trình thực sự dùng cạnh.
- **RQ4 – Báo cáo phạm vi.** Một báo cáo phạm vi kiểm tra theo từng mục, chỉ dùng thông tin bên nhận có được (SBOM + POM/JAR công
  khai trên registry), phản ánh phần cảnh báo bị mất tốt đến đâu, so với điểm đủ trường và thông báo sẵn có của scanner?

### 7.2 Dữ liệu

**Đơn vị phân tích:** một bản phát hành *R = groupId:artifactId:version* trên Maven Central có SBOM CycloneDX công bố, POM và JAR.

| Nguồn | Dùng cho | Ghi chú đã kiểm tra |
|---|---|---|
| **sbom-mc** (Gamage et al., MSR 2025; mã `github.com/chains-project/sbom-mc`, Apache-2.0; dữ liệu Zenodo 10047561, CC-BY-4.0) | khung lấy mẫu chính | 14.071 SBOM của 7.290 bản phát hành, lấy từ mẫu ngẫu nhiên 10% nút release của đồ thị Maven Central. `sboms.tar.gz` 590 MB (vừa máy cá nhân); dump Neo4j 3,6 GB tuỳ chọn. Repo có sẵn `dependency_mismatches.json` (SBOM lệch đồ thị Maven Central) để chọn tầng mẫu |
| **Maven Central** (SBOM, POM, JAR cùng thư mục) | tải dữ liệu từng bản phát hành | repo đã có `bench/collect_maven.py` tải SBOM `-cyclonedx.json` và POM |
| **JBomAudit** (Zenodo 14278840, CC-BY-4.0 / Apache-2.0) | công cụ `jarpkginfo` để dựng lớp bytecode; đối chiếu nhãn M1–M3 trên phần giao | artifact chỉ có **5 cặp SBOM+JAR mẫu**; dữ liệu lớn là pickle 6,94 GB + kết quả trung gian 18,22 GB, tác giả khuyến nghị 32–64 GB RAM |
| **Kishimoto et al.** (MSR 2025, Zenodo 14233415, 312 KB) | kiểm tra có kiểm soát, định dạng SPDX | 46 SBOM Java (SPDX Lite) đã hiệu chỉnh tự động + thủ công, chọn từ 798 SBOM sinh bằng Maven |
| **Mẫu pilot trong repo** (`data/bench/A/maven/`, 32 bản phát hành của 18 artifact Apache/Vert.x) | chạy thử toàn quy trình | đã có SBOM công bố + POM; cần bổ sung JAR và phân giải Maven |
| **OSV snapshot Maven** (`data/osv/`) | advisory cố định ngày | đã có, matcher `vera/vuln.py` (chế độ strict) |

**Tiêu chí chọn mẫu:** CycloneDX JSON; generator `cyclonedx-maven-plugin` làm tầng chính (Gradle làm tầng phụ vì POM không phản
ánh đúng cách Gradle phân giải); packaging `jar`; POM phân giải được. Phân tầng theo năm, kích thước đồ thị và generator. Mục tiêu
**300–500 bản phát hành**, chốt cỡ mẫu sau pilot dựa trên tần suất cảnh báo bị mất.

### 7.3 Dựng inventory tham chiếu (*R_ref*)

1. **Lớp POM** (*R_pom*): phân giải POM đã phát hành bằng Maven (container `maven`), lấy cây phụ thuộc với phiên bản chính xác và
   cạnh. Phạm vi scope khớp với cấu hình generator suy ra từ metadata của SBOM; nếu không suy ra được, dùng mặc định của plugin và
   ghi rõ. POM và POM cha trên Maven Central là bất biến, nên phân giải lại cho kết quả xác định (trừ dải phiên bản và SNAPSHOT,
   được đánh dấu riêng).
2. **Lớp bytecode** (*R_jar*): chạy `jarpkginfo` của JBomAudit để lấy các gói mà lớp trong JAR tham chiếu tới, ánh xạ sang
   groupId:artifactId. Bytecode không mang phiên bản, nên lớp này chỉ xác nhận *sự có mặt*. Code được gộp sẵn vào JAR (shaded)
   nhận diện riêng qua `META-INF/maven/**/pom.properties`, kèm phiên bản nếu có.
3. **Độ tin cậy nhãn:** *khẳng định* (cả hai lớp), *chỉ POM*, *chỉ bytecode*. Kết quả chính báo cáo trên nhãn *khẳng định*, phần
   còn lại làm phân tích độ nhạy.
4. **Kiểm tra thủ công:** rút ngẫu nhiên khoảng 50 khác biệt, kiểm tra theo tiêu chí viết sẵn; báo cáo tỷ lệ nhãn sai.

### 7.4 Quy trình đo

1. **So khớp** *S_pub* với *R_ref* theo groupId:artifactId (chuẩn hoá purl) → gán nhãn D0–D4 cho từng component; một component
   có thể mang nhiều nhãn (mục 2.1).
2. **Quét** với mỗi scanner *T* ∈ {osv-scanner, Grype, Trivy} (Dependency-Track tuỳ chọn, để so với JBomAudit) và matcher tham
   chiếu `vera/vuln.py` trên các biến thể:
   - *S_pub* (nguyên trạng), *R_ref* (chuẩn hoá thành CycloneDX với purl chuẩn);
   - *S_canon*: cùng nội dung thông tin với *S_pub*, chỉ chuẩn hoá cách ghi (purl chuẩn, điền trường version từ purl…), dùng cho RQ2;
   - *S_pub ⊕ sửa_K*: sửa bằng oracle tổ hợp loại thiếu hụt *K* ∈ {D1}, {D2}, {D3}, {D2, D3}, {D1, D2, D3}, dùng cho RQ1 và để
     quy nguyên nhân khi một component mang nhiều nhãn (mục 2.3). D4 không đổi kết quả của scanner nên đo riêng ở RQ3.
   Cơ sở dữ liệu của mỗi scanner được cố định phiên bản và ngày.
3. **Chỉ số:**
   - recall cảnh báo của *S_pub* theo từng scanner: |A_T(S_pub) ∩ A_T(R_ref)| / |A_T(R_ref)|; số cảnh báo thừa;
   - quy nguyên nhân từng cảnh báo bị mất: `D1`, `D2`, `D3`, `D2|D3` (thay thế nhau), `D2&D3` (chỉ sửa cùng lúc mới đủ),
     `none`; cộng theo loại bằng phần chia Shapley để không đếm hai lần (mục 2.3);
   - tỷ lệ M-vắng / M-bỏ qua / M-sai trong cảnh báo bị mất, xác định bằng nhãn dữ liệu + biến thể sửa (mục 2.2), không dựa vào
     cảnh báo thừa; số cảnh báo M-sai có cảnh báo thừa đi kèm được báo cáo riêng như đặc điểm phụ;
   - D3 báo cáo theo nhãn con (missing / purlonly / fieldonly / range / wrong), không gộp thành "thiếu trường version";
   - khoảng tin cậy bootstrap **theo bản phát hành** (component trong cùng bản phát hành không độc lập).
4. **Báo cáo phạm vi, phiên bản 0 (RQ4):** luật đơn giản, chưa phải thuật toán. Mỗi mục được gán trạng thái và mã lý do (không
   purl, hệ sinh thái không hỗ trợ, thiếu/giữ chỗ phiên bản, dải phiên bản, mục mồ côi…). Thêm tín hiệu mức tài liệu: tỷ lệ mục
   mồ côi, khai báo `compositions`/độ đầy đủ, chênh lệch với phụ thuộc khai báo trong POM tải từ registry.
   **Đánh giá:**
   - mức component: precision/recall của nhãn *chưa đối chiếu được* so với "component mang cảnh báo bị mất";
   - mức bản phát hành: tương quan hạng giữa tỷ lệ chưa đối chiếu và tỷ lệ cảnh báo bị mất; AUROC cho "bản phát hành có mất cảnh báo";
   - baseline: điểm chất lượng SBOM (sbomqs, số trường tối thiểu theo NTIA 2021 / 2026 Minimum Elements) và cảnh báo sẵn có của scanner;
   - D1 (component vắng hoàn toàn) không phát hiện được từ file đơn lẻ → đánh giá riêng phiên bản báo cáo có dùng POM từ registry.

### 7.5 Thí nghiệm phụ có kiểm soát

Dùng lại 9 toán tử suy giảm trong `bench/degrade.py` trên *S_canon* để đo độ nhạy của từng scanner với từng loại thiếu hụt khi
mọi yếu tố khác giữ nguyên. Khác SVS-TEST ở chỗ xuất phát từ SBOM thật và quy về từng trường; đây là phần phụ, kết quả chính là RQ1–RQ4
trên lỗi tự nhiên.

### 7.6 Rủi ro và cách giảm

| Rủi ro | Cách giảm |
|---|---|
| *R_ref* không phải sự thật (phân giải POM là góc nhìn của chính artifact; ánh xạ bytecode → artifact có sai số: trên bộ kiểm thử của JBomAudit, precision 90–93% cho nhóm thiếu M1–M3 và 76–81% cho nhóm sai N1–N3) | nhãn ba mức tin cậy; kiểm tra thủ công; báo cáo độ nhạy; so với nhãn JBomAudit trên phần giao |
| Ít cảnh báo bị mất, kết quả "nhạt" | pilot để ước lượng tần suất trước khi chốt cỡ mẫu; kết quả âm tính (SBOM Maven công bố phần lớn đủ, phần mất tập trung ở loại X) vẫn có giá trị |
| Khác biệt cơ sở dữ liệu giữa scanner bị tính nhầm thành lỗi SBOM | so mỗi scanner với chính nó trên *R_ref*; cố định phiên bản DB |
| Khác cấu hình scope bị tính thành thiếu | nhãn D0 riêng, không gộp vào D1 |
| Trùng SVS-TEST / JBomAudit | bảng khác biệt mục 5; nêu rõ phần mới là SBOM công bố + quy nguyên nhân + đánh giá báo cáo phạm vi |
| Build Gradle không phản ánh qua POM | tầng chính chỉ Maven; Gradle báo cáo riêng |

### 7.7 Đầu ra dự kiến

1. Bộ dữ liệu: các bản phát hành Maven với *S_pub*, *R_ref* (ba mức tin cậy), nhãn D0–D4 theo component, cảnh báo theo scanner.
2. Bảng phân rã cảnh báo bị mất theo loại thiếu hụt × cơ chế × scanner.
3. Báo cáo phạm vi kiểm tra v0 và kết quả đánh giá so với điểm đủ trường.
4. Danh sách loại lỗi đáng ưu tiên sửa, làm đầu vào cho bước thuật toán sau (mục 9).

---

## 8. Khả thi và tài nguyên

### 8.1 Dùng lại từ repo VERA

| Thành phần | Vai trò mới |
|---|---|
| `vera/vuln.py` (matcher OSV offline, `strict=True`) | matcher tham chiếu; đã khớp 100% với osv-scanner trên 30 SBOM, 1.052 phát hiện (báo cáo VERA §6.9) |
| `bench/osv_agreement.py`, image `ghcr.io/google/osv-scanner` | chạy osv-scanner trong Docker |
| `bench/collect_maven.py` | mở rộng để tải SBOM + POM + JAR theo danh sách sbom-mc |
| `data/osv/` (snapshot Maven) | advisory cố định ngày |
| `bench/degrade.py` | thí nghiệm phụ có kiểm soát (7.5) |
| `vera/quality.py`, `vera/sbom_io.py` | đọc SBOM, chẩn đoán trường thiếu; khởi điểm cho báo cáo phạm vi v0 |
| `data/bench/A/maven/`, `data/bench/real_tool/maven/` | mẫu pilot; ví dụ D3 thật (Syft ghi `UNKNOWN`) |

**Cần bổ sung:** image Maven để phân giải POM, image Grype và Trivy, `jarpkginfo` (pip), sbomqs (binary), mô-đun so khớp
*S_pub*–*R_ref*, khung sinh biến thể (*S_canon*, *S_pub ⊕ sửa_k*), mô-đun báo cáo phạm vi v0.

### 8.2 Tính toán: máy cá nhân hay cloud

| Bước | Tài nguyên | Chạy ở đâu |
|---|---|---|
| Tải 300–500 bộ SBOM + POM + JAR | vài GB đĩa, mạng | máy cá nhân |
| Phân giải Maven | cache `~/.m2` cỡ vài GB; vài chục giây mỗi bản phát hành | máy cá nhân |
| `jarpkginfo` | khoảng 5 giây mỗi cặp (theo artifact appendix) | máy cá nhân |
| osv-scanner / Grype / Trivy / matcher OSV | nhẹ, Docker | máy cá nhân |
| *(Tuỳ chọn)* mở pickle 6,94 GB + JSON trung gian 18,22 GB của JBomAudit để lấy nhãn M1–M3 | 32–64 GB RAM theo khuyến nghị của tác giả | **Kaggle** (CPU notebook khoảng 30 GB RAM, sát ngưỡng) hoặc **VM thuê theo giờ** loại 64 GB RAM; chạy một lần, chỉ xuất CSV nhỏ (danh sách bản phát hành + nhãn) về máy |

Lưu ý khi dùng Kaggle: notebook không có Docker (osv-scanner, Syft chạy bằng binary nếu cần), phải bật Internet cho notebook,
có giới hạn thời gian phiên và dung lượng đĩa. Giới hạn cụ thể cần kiểm tra lại lúc chạy. Khung lấy mẫu chính dùng sbom-mc nên
đề tài **không phụ thuộc** vào bước này; nó chỉ phục vụ đối chiếu nhãn với JBomAudit.

### 8.3 Lộ trình (6 tuần)

| Tuần | Việc | Tiêu chí xong |
|---|---|---|
| 1 | Pilot 32 bản phát hành trong repo: tải JAR, phân giải Maven, `jarpkginfo`, so khớp, quét osv-scanner | có bảng D0–D4 và cảnh báo bị mất cho pilot; ước lượng tần suất để chốt cỡ mẫu |
| 2–3 | Thu thập 300–500 bản phát hành từ sbom-mc; dựng *R_ref*; kiểm tra thủ công 50 khác biệt | bộ dữ liệu + tỷ lệ nhãn sai |
| 4 | Thêm Grype, Trivy; sinh *S_canon* và *S_pub ⊕ sửa_k*; trả lời RQ1–RQ2 | bảng phân rã loại × cơ chế × scanner |
| 5 | Báo cáo phạm vi v0 + baseline điểm đủ trường; RQ4; RQ3 trên quy trình lọc theo đường dẫn | bảng đánh giá RQ3–RQ4 |
| 6 | Viết báo cáo kết quả, phân tích độ nhạy, mối đe doạ tính hợp lệ | báo cáo hoàn chỉnh |

---

## 9. Quan hệ với VERA và bước thuật toán sau

VERA hiện là một thuật toán **sửa SBOM** (khôi phục phiên bản, định danh, component bắc cầu) và đo tác động lên đánh giá lỗ hổng.
Đề tài này đi trước một bước: **đo xem trên SBOM công bố, loại thiếu hụt nào thực sự làm mất cảnh báo và mất ở đâu**. Kết quả đo
quyết định thuật toán nào đáng làm:

- nếu phần lớn mất cảnh báo là **M-bỏ qua** → chỉ cần chuẩn hoá đầu vào trước khi quét (rẻ, không cần suy luận);
- nếu là **D3 (phiên bản giữ chỗ/thiếu)** → phần khôi phục phiên bản của VERA (temporal resolver, POM cha) áp dụng trực tiếp;
- nếu là **D1 (component vắng)** → cần bằng chứng ngoài file (POM/JAR từ registry); agent chỉ có lý khi phải nối nhiều nguồn bằng chứng.

Vì vậy thiết kế thuật toán được để sau, khi có số liệu RQ1–RQ2.

---

## 10. Đính chính so với bản survey trước

Kết quả kiểm tra lại nguồn ngày 27/11/2026:

1. **CHRONO-RESOLUTION** chỉ gồm npm, PyPI và crates.io (ICSME 2026, track dữ liệu), **không có Maven**. Với phạm vi Maven, phần
   trùng với hướng tái dựng lịch sử nhỏ hơn bản trước ngụ ý.
2. **Ca "Apache Arrow"** trong JBomAudit cụ thể là `flight-sql-jdbc-driver 12.0.0` thiếu `logback-classic 1.2.3`, công cụ là
   Dependency-Track.
3. **JBomAudit đã gắn nhãn *undetermined*** cho trường hợp không giải quyết được (tính năng động, phụ thuộc không công khai) và
   loại chúng khỏi đo đạc. Ý tưởng "báo chưa biết" không mới; phần mới là đánh giá báo cáo phạm vi bằng cảnh báo bị mất thật.
4. **SVS-TEST** khuyến nghị scanner theo dõi component nào đã được dùng để tra cứu và báo phần lệch, nhưng chưa xây. Điều này vừa
   củng cố động lực, vừa buộc đề tài phải dẫn SVS-TEST là nguồn gốc ý tưởng.
5. **Artifact JBomAudit** chỉ có 5 cặp SBOM+JAR mẫu; dữ liệu lớn cần 32–64 GB RAM. Khung lấy mẫu chính chuyển sang **sbom-mc**
   (Gamage et al., MSR 2025), một nguồn bản trước chưa nhắc.
6. **Bổ sung** hai công trình gần: Gamage et al. (MSR 2025, SBOM trên Maven Central) và *Poking Around in the Dark* (arXiv 2606.02442).
7. **PIP-sbom** là công cụ trong bài của Benedetti et al., ACNS 2025 (LNCS), không phải tên bài báo.
8. Không tìm thấy trong repo danh sách "54 công trình" mà bản survey trước dựa vào; báo cáo này chỉ dùng các nguồn ở mục 11.

**Điều chỉnh thiết kế sau phản biện (28/11/2026):**

9. Bản đầu gán mỗi cảnh báo bị mất vào đúng một loại thiếu hụt. Nay phân loại cho phép một component mang nhiều nhãn, còn quy
   nguyên nhân làm bằng thí nghiệm sửa riêng và sửa kết hợp (thêm biến thể sửa D2+D3), báo cáo `D2|D3` / `D2&D3` và phần chia
   Shapley (mục 2.1, 2.3).
10. Bản đầu nhận diện M-sai bằng "cảnh báo mất đi kèm cảnh báo thừa". Điều kiện này không bắt buộc: phiên bản sai không có
    advisory chỉ gây bỏ sót. Nay M-sai xác định bằng nhãn dữ liệu sai cộng với việc sửa giá trị làm đổi kết quả (mục 2.2).
11. D3 tách theo nơi chứa thông tin (missing / purlonly / fieldonly / range / wrong). Thiếu trường `version` khi purl còn phiên
    bản là vấn đề của scanner (M-bỏ qua), khác với phiên bản không có ở đâu (M-vắng) (mục 2.1).

---

## 11. Tài liệu tham khảo

Cột *Kiểm tra*: **TV** = đã đọc toàn văn; **TT** = đã đọc trang tóm tắt/trang chính thức; **GT** = trang gốc chặn truy cập tự
động, xác minh qua trang thông báo của cơ quan phát hành hoặc kết quả tìm kiếm; **bản lưu** = PDF đã có trong
`tai_lieu_tham_khao/` từ giai đoạn VERA, không đọc lại trong lần khảo sát này.

| # | Tài liệu | Liên kết | Kiểm tra |
|---|---|---|---|
| 1 | Y. Xiao, D. Kirat, D. L. Schales, J. Jang, L. Xing, X. Liao. *JBomAudit: Assessing the Landscape, Compliance, and Security Implications of Java SBOMs*. NDSS 2025 | [PDF](https://www.ndss-symposium.org/wp-content/uploads/2025-322-paper.pdf) · [artifact Zenodo 14278840](https://zenodo.org/records/14278840) | TV |
| 2 | S. Yu, W. Song, X. Hu, H. Yin. *On the Correctness of Metadata-based SBOM Generation: A Differential Analysis Approach*. DSN 2024 | [PDF](https://www.cs.ucr.edu/~heng/pubs/sbom-dsn24.pdf) | TV |
| 3 | Y. Gamage, N. Gonzalez Fernandez, M. Monperrus, B. Baudry. *Software Bills of Materials in Maven Central*. MSR 2025 | [arXiv:2501.13832](https://arxiv.org/abs/2501.13832) · [mã sbom-mc](https://github.com/chains-project/sbom-mc) · [dữ liệu Zenodo 10047561](https://zenodo.org/records/10047561) | TV |
| 4 | R. Kishimoto, T. Kanda, Y. Manabe, K. Inoue, S. Qiu, Y. Higo. *A Dataset of Software Bill of Materials for Evaluating SBOM Consumption Tools*. MSR 2025 | [arXiv:2504.06880](https://arxiv.org/abs/2504.06880) · [Zenodo 14233415](https://doi.org/10.5281/zenodo.14233415) | TT |
| 5 | A. Zięba-Kozarzewski. *No Edges, No Verdict: A Large-Scale Empirical Study of Declared Dependency Graphs in 78K SBOMs in the Wild*. arXiv, 07/2026 (v. 11/2026) | [arXiv:2607.22140](https://arxiv.org/abs/2607.22140) | TT + HTML |
| 6 | M. Rosso, M. A. J. Jaffar, A. Brighente, M. Conti. *A Practical Solution to Systematically Monitor Inconsistencies in SBOM-based Vulnerability Scanners* (SVS-TEST). SAC 2026 | [arXiv:2512.17710](https://arxiv.org/abs/2512.17710) | TT + HTML |
| 7 | J. Bufalino, M. Di Francesco, A. Blaise, S. Secci. *SBOMproof: Beyond Alleged SBOM Compliance for Supply Chain Security of Container Images*. arXiv, 10/2025 | [arXiv:2510.05798](https://arxiv.org/abs/2510.05798) | TT |
| 8 | E. O'Donoghue, B. Boles, C. Izurieta, A. M. Reinhold. *Impacts of Software Bill of Materials (SBOM) Generation on Vulnerability Detection*. SCORED 2024 | [PDF](https://www.cs.montana.edu/izurieta/pubs/SCORED2024.pdf) | TV |
| 9 | S. Rasheed, M. McPhee, L. Patterson, S. MacDonell, J. Dietrich. *Hidden Dependencies and Component Variants in SBOM-Based Software Composition Analysis*. arXiv, 04/2026 | [arXiv:2604.21278](https://arxiv.org/abs/2604.21278) | TT |
| 10 | F. Reichmann, W. Krane, A. Naiakshina, M. Johns, S. Koch. *Poking Around in the Dark: Why a Shared Understanding of Components Matters*. arXiv, 06/2026 | [arXiv:2606.02442](https://arxiv.org/abs/2606.02442) | TT |
| 11 | C. Li, Z. Xue, C. Li, Y. Hu, Y. Wu, D. Zou. *From Component Snapshots to Lifecycle Traces: Agent-Based Software Composition Analysis* (SCA-Agent). arXiv, 09/2026 | [arXiv:2609.18391](https://arxiv.org/abs/2609.18391) | TT |
| 12 | D. Pinckney, F. Cassano, A. Guha, J. Bell. *A Large Scale Analysis of Semantic Versioning in NPM*. arXiv, 2023 | [arXiv:2304.00394](https://arxiv.org/abs/2304.00394) | TT |
| 13 | I. Rahman, J. Marley, R. Paramitha, L. Williams. *CHRONO-RESOLUTION: A Dependency Resolution Dataset at Release Points for npm, PyPI, and crates.io Packages*. ICSME 2026 (Tool Demo & Data Showcase) | [arXiv:2607.15315](https://arxiv.org/abs/2607.15315) | TT |
| 14 | Moriwaki. *sbom-unifier: Integration Framework for Heterogeneous SBOMs*. arXiv, 2026 | [arXiv:2608.30708](https://arxiv.org/abs/2608.30708) | bản lưu trong `tai_lieu_tham_khao/` |
| 15 | G. Benedetti, S. Cofano, A. Brighente, M. Conti. *The Impact of SBOM Generators on Vulnerability Assessment in Python: A Comparison and a Novel Approach* (PIP-sbom). ACNS 2025, LNCS | [doi:10.1007/978-3-031-95764-2_19](https://doi.org/10.1007/978-3-031-95764-2_19) · [arXiv:2409.06390](https://arxiv.org/abs/2409.06390) | GT |
| 16 | L. Zhou, M. Dacier, C. Konstantinou. *A Reality Check on SBOM-based Vulnerability Management: An Empirical Study and A Path Forward*. arXiv, 11/2025 (v2 04/2026) | [arXiv:2511.20313](https://arxiv.org/abs/2511.20313v2) | TT; bản lưu trong `tai_lieu_tham_khao/` |
| 17 | Y. Churakova, M. Ekstedt, L. Schmid. *Vexed by VEX tools: Consistency evaluation of container vulnerability scanners*. arXiv, 2025 (v. 03/2026) | [arXiv:2503.14388](https://arxiv.org/abs/2503.14388) | TT |
| 18 | MITRE (M. Chase, S. Christey Coley, M. Zuk). *Considerations for Managing Challenges in Software Bill of Materials (SBOM) Data Normalization*. 22/04/2026 | [trang MITRE](https://www.mitre.org/news-insights/publication/considerations-managing-challenges-software-bill-materials-sbom-data) · [PDF](https://www.mitre.org/sites/default/files/2026-04/PR-26-0685-Considerations-for-Managing-Challenges-in-Software-Bill-of-Materials.pdf) | GT |
| 19 | CISA, NSA, FBI và đối tác quốc tế. *2026 Minimum Elements for a Software Bill of Materials (SBOM)*. 29/07/2026 | [cyber.gov.au](https://www.cyber.gov.au/publication/2026-minimum-elements-for-a-software-bill-of-materials-sbom) · [PDF CISA](https://www.cisa.gov/sites/default/files/2026-07/2026_cisa_sbom_minimum_elements_508c.pdf) | GT |
| 20 | NTIA. *The Minimum Elements For a Software Bill of Materials*. 2021 | bản lưu trong `tai_lieu_tham_khao/` | bản lưu |
| 21 | CISA. *Minimum Requirements for Vulnerability Exploitability eXchange (VEX)*. 04/2023 | [PDF](https://www.cisa.gov/sites/default/files/2023-04/minimum-requirements-for-vex-508c.pdf) | GT |
| 22 | ENISA. *SBOM Landscape Analysis – Towards an Implementation Guide*, bản nháp công khai v1.2, 12/2025 | [PDF](https://www.enisa.europa.eu/sites/default/files/2025-12/SBOM%20Analysis%20-%20Towards%20an%20Implementation%20Guide_v1.20-Published.pdf) | GT |
| 23 | OpenChain Project. *SBOM Document Quality Guide: Compliance Management Guide for the Supply Chain*, 2026.04.03 | [GitHub](https://github.com/OpenChain-Project/SBOM-wg/tree/main/Cross-Industry-SBOM-Quality-Guide) | TT (tệp tổng quan) |
| 24 | NTIA. *Software Component Transparency: Healthcare Proof of Concept Report*. 01/10/2019 (tr. 12–13) | [PDF](https://www.ntia.gov/files/ntia/publications/ntia_sbom_healthcare_poc_report_2019_1001.pdf) | TV |
| 25 | OpenSSF. *OSV Schema* | [ossf.github.io/osv-schema](https://ossf.github.io/osv-schema/) | tài liệu kỹ thuật |
