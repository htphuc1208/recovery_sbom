# Báo cáo kết quả: SBOM Maven công bố thiếu gì, và scanner mất bao nhiêu cảnh báo

Hoàng Tấn Phúc · 27/11/2026 · thiết kế nghiên cứu và khảo sát tài liệu: [khao_sat_sbom_thieu_thong_tin.md](khao_sat_sbom_thieu_thong_tin.md)

Mã nguồn: `study/` (fetch, bytecode, inventory, scan, analyze, coverage, audit, summarize). Bảng số liệu: `results/study/`.
Dữ liệu trung gian (SBOM, POM, JAR, cây Maven, kết quả quét): `data/study/` (không đưa lên git).

---

## Tóm tắt

Nghiên cứu lấy **323 bản phát hành** trên Maven Central có SBOM CycloneDX (106 dự án), đối chiếu từng SBOM với một **inventory
tham chiếu** dựng từ POM đã phát hành (phân giải bằng Maven) và JAR (bytecode, phần shaded). Mỗi SBOM và các biến thể của nó được
quét bằng ba scanner chạy offline: osv-scanner, Grype và Trivy. Khoảng tin cậy 95% là bootstrap theo dự án, có trọng số theo tầng
mẫu.

1. **Recall cảnh báo** của SBOM công bố so với tham chiếu là **92,8% [80,0; 99,6]**. Tính riêng các scope đi kèm sản phẩm
   (compile, runtime, shaded) thì là **96,3% [90,3; 99,6]**. Ba scanner cho kết quả gần như trùng nhau.
2. **Mất cảnh báo hiếm và dồn vào vài bản phát hành.** Mỗi scanner mất 401 cảnh báo, nằm trong 11/323 bản (3,9% có trọng số).
   Riêng 3 bản Apache ORC chiếm 340 cảnh báo.
3. **Phần lớn cảnh báo "mất" không do SBOM sai** mà do SBOM chỉ mô tả *một* môi trường build. 376/401 cảnh báo đến từ khác biệt
   môi trường: POM cha của ORC có profile kích hoạt theo JDK ≥ 17, nên người dùng chạy JDK 17 nhận hadoop 3.3.4 còn SBOM ghi
   hadoop 2.x. Hai trường hợp còn lại là bản `-hadoop3` của HBase và `dependencyManagement` chỉ có lúc build. Chỉ **24 cảnh báo
   (4 bản phát hành) là lỗ hổng thật của SBOM**: thư viện gộp vào JAR (shaded) không được liệt kê, và một SBOM Gradle rỗng. Tính
   riêng nhóm này, recall là **99,6% [98,7; 100]**.
4. **Không có trường hợp scanner bỏ qua dữ liệu có sẵn** (M-bỏ qua = 0):
   - mọi mục trong SBOM đều có purl và phiên bản cụ thể;
   - không có nhãn D2 (định danh) hay D3-thiếu (phiên bản trống, giữ chỗ, dải);
   - biến thể chuẩn hoá cho đúng recall như bản gốc.

   Toàn bộ phần mất là do dữ liệu vắng (D1) hoặc khác phiên bản (D3-wrong). Trong 30 cảnh báo M-sai, 16 cái không có cảnh báo
   thừa đi kèm, nên M-sai được xác định bằng nhãn dữ liệu sai cộng với thí nghiệm sửa, không dựa vào cảnh báo thừa.
5. **SBOM chứa thừa nhiều hơn chứa thiếu.** Số cảnh báo không có trong tham chiếu bằng **32,7% [19,6; 48,4]** số cảnh báo thật,
   gấp khoảng 5 lần số cảnh báo bị mất. Chúng đến từ thành phần ngoài scope, module anh em của plugin đời cũ (< 2.7.4) và SBOM
   kiểu aggregate hoặc BOM.
6. **Báo cáo phạm vi (RQ4):** xét từng mục trong file, cả 23.337 mục đều "đối chiếu được", nên tín hiệu mức file bằng 0 (AUROC
   0,50), và điểm đủ trường cũng gần như không phân biệt được (NTIA AUROC 0,50). Kiểm tra chéo **POM + JAR** tải từ registry gắn
   cờ 31/323 bản và **bắt được cả 4/4 bản mất cảnh báo do lỗi SBOM**; sbomqs phải gắn cờ 161 bản mới bắt đủ 4. Không tín hiệu nào
   chỉ dựa trên SBOM bắt được nhóm khác biệt môi trường.
7. **Kiểm tra thủ công** 80 khác biệt (hai vòng): vòng 1 tìm ra 3 lỗi pipeline, đã sửa và chạy lại. Ở vòng 2, tỷ lệ nhãn sai do
   pipeline còn 1/30 (gói `.deb`, giới hạn đã biết của tham chiếu dựa trên POM).
8. **Thí nghiệm có kiểm soát** (162 thành phần trong 15 SBOM thật, 5 loại lỗi tiêm vào) xác nhận cách quy nguyên nhân nhiều nhãn:
   - lỗi `{"name": …, "version": "UNKNOWN"}` được gán đủ ba nhãn D2 + D3, và chỉ sửa cả hai mới đưa 98 cảnh báo trở lại (`D2&D3`);
   - phiên bản chỉ ở trường `version` là **M-bỏ qua với Trivy** (mất 115/115 cảnh báo), trong khi Grype và osv vẫn đọc được;
   - trên thành phần không có phiên bản, osv và Grype khớp theo tên, gây nhiều cảnh báo thừa (osv: 170 thừa so với 51 đúng).
     Những lần khớp này không được tính là khôi phục.

**Ý nghĩa cho bước thuật toán:** với SBOM do plugin CycloneDX tạo, sửa ở mức trường (purl, phiên bản), tức kiểu VERA, gần như
không có gì để sửa. Hai việc đáng làm là (a) **kiểm tra đầy đủ phía bên nhận** bằng POM và JAR công khai (rẻ và chính xác cho
shaded và Gradle), và (b) **đối chiếu theo môi trường**: chỉ ra khi danh sách phụ thuộc người dùng thực sự nhận khác với danh sách
SBOM mô tả.

---

## 1. Câu hỏi nghiên cứu

Giữ nguyên như thiết kế (mục 7.1 bản khảo sát):

- **RQ1 – Mức độ:** mỗi loại thiếu hụt (D1 vắng thành phần, D2 định danh, D3 phiên bản, D4 cạnh) xuất hiện bao nhiêu và làm mất
  bao nhiêu cảnh báo, với từng scanner?
- **RQ2 – Cơ chế:** cảnh báo mất do dữ liệu vắng (M-vắng), do scanner bỏ qua dữ liệu có sẵn (M-bỏ qua), hay do dữ liệu sai (M-sai)?
- **RQ3 – Cạnh:** quy trình lọc cảnh báo theo đường dẫn phụ thuộc sẽ loại nhầm bao nhiêu cảnh báo khi đồ thị thiếu cạnh?
- **RQ4 – Báo cáo phạm vi:** một báo cáo chỉ dùng dữ liệu bên nhận có được phản ánh phần cảnh báo bị mất tốt đến đâu, so với điểm
  đủ trường (sbomqs, NTIA)?

## 2. Dữ liệu

### 2.1 Khung và mẫu

| Bước | Số lượng |
|---|---|
| sbom-mc (Gamage et al., MSR 2025; Zenodo 10047561): tệp SBOM | 13.687, trong đó 6.748 tệp JSON |
| SBOM JSON có ít nhất một phụ thuộc (theo SBOM hoặc đồ thị Maven Central) | 6.242 tệp · 2.200 artifact · 121 dự án |
| Mỗi artifact chọn ngẫu nhiên 1 bản phát hành; tối đa 4 artifact mỗi dự án mỗi tầng | **452** (290 tầng *khớp*, 162 tầng *lệch*) |
| Mẫu chính (lấy nhiều hơn ở tầng *lệch*, 1/3 mẫu) | **360** (240 khớp, 120 lệch) |
| Phân tích được (Maven phân giải được POM đã phát hành) | **323** (234 khớp, 89 lệch) · 106 dự án |
| Mẫu pilot (`data/bench/A/maven`, tách riêng) | 32 bản phát hành của 18 artifact |

*Tầng* lấy từ cờ `dependencies_match` của sbom-mc (SBOM khớp hay lệch đồ thị phụ thuộc Maven Central). Ước lượng có trọng số
`kích thước tầng / số bản phân tích được trong tầng`.

**Giới hạn 4 artifact mỗi dự án** được thêm sau khi lấy mẫu thử: không có nó, OpenDaylight chiếm khoảng 130/360 mẫu, và kết quả
chủ yếu phản ánh cấu hình build của một dự án. Vì vậy các ước lượng đại diện cho tổng thể *cân bằng theo dự án*, không phải toàn bộ
2.200 artifact.

**37 bản bị loại** (6 khớp, 31 lệch) vì Maven không dựng được cây phụ thuộc:
- 32 bản: POM cha hoặc BOM không phân giải được, hoặc POM là aggregator;
- 2 bản: lỗi tycho (Eclipse);
- 1 bản: phụ thuộc của một gói `war` không thu thập được;
- 2 bản: hết thời gian.

Tầng *lệch* bị loại nhiều hơn hẳn, nên kết quả có thể **đánh giá thấp** khác biệt ở nhóm SBOM khó nhất (mục 10).

Trong 323 bản: 312 SBOM do cyclonedx-maven-plugin tạo (2.1.1–2.8.1; 54 bản dùng bản cũ hơn 2.7.4), 11 do cyclonedx-gradle-plugin.
Mục tiêu: `makeBom` 201, `makeAggregateBom` 24, không ghi 98. 241 bản có ít nhất một cảnh báo
trong tham chiếu.

### 2.2 Công cụ và cơ sở dữ liệu (cố định ngày)

| Công cụ | Phiên bản | Cơ sở dữ liệu |
|---|---|---|
| osv-scanner | 2.7.1 (osv-scalibr 0.5.3), offline | OSV Maven, tải 27/11/2026 |
| Grype | 0.122.1 | DB schema v6.1.10, dựng 26/11/2026; tắt tự cập nhật và kiểm tra hash |
| Trivy | 0.76.2, `--skip-db-update` | DB 26/11/2026 |
| sbomqs | 2.1.3 | điểm tổng và hồ sơ `ntia` |
| Maven | 3.9.11, JDK 17.0.17 (container `maven:3.9.11-eclipse-temurin-17`), maven-dependency-plugin 3.8.1 | Maven Central |

## 3. Phương pháp (như đã thực hiện)

### 3.1 Inventory tham chiếu *R_ref*

1. **Lớp POM:** chạy `dependency:tree` (JSON) trên POM đã phát hành, tức góc nhìn của *người dùng* khi khai báo phụ thuộc vào
   artifact này. Scope lấy đúng như SBOM khai báo (thuộc tính `maven.scopes`, hoặc chuỗi scope trong tên công cụ như
   `compile+provided+runtime+system`). Nếu SBOM không khai báo thì lấy `compile, runtime`. Scope hiệu lực tính theo đường dẫn: con
   của một nút `provided` cũng là `provided`. Bản thân artifact gốc không tính.
2. **Lớp shaded:** thành phần gộp sẵn trong JAR, nhận diện qua `META-INF/maven/**/pom.properties`.
3. **Lớp bytecode** (mức tin cậy cho từng thành phần): tự phân tích constant pool của lớp trong JAR (`study/bytecode.py`), thay cho
   `jarpkginfo` của JBomAudit. Có 4 mức:

   | Mức | Ý nghĩa |
   |---|---|
   | `code` | code của artifact tham chiếu tới gói của thành phần |
   | `nocode` | thành phần có lớp nhưng code của artifact không tham chiếu |
   | `noclass` | thành phần không có lớp nào (POM hoặc tài nguyên) |
   | `shaded` | thành phần gộp sẵn trong JAR |

   Trên 19.045 thành phần tham chiếu: code 14.267 · noclass 2.373 · nocode 2.289 · shaded 116.

**Nhãn từng thành phần** (một thành phần có thể mang nhiều nhãn cùng lúc, ví dụ không groupId + không purl + phiên bản
`UNKNOWN` → D2-nogroup, D2-nopurl, D3-missing):

| Nhãn | Định nghĩa |
|---|---|
| D1 | vắng trong SBOM |
| D2-group / nogroup / nopurl / purlform | khác biệt về định danh |
| D3-missing | không có phiên bản ở đâu (trường `version` và purl đều trống hoặc giữ chỗ) |
| D3-purlonly / D3-fieldonly | phiên bản chỉ có trong purl / chỉ có trong trường `version` (thông tin vẫn có trong file) |
| D3-range / D3-wrong | dải phiên bản / phiên bản cụ thể khác tham chiếu |
| D4-unreach | có mặt trong SBOM nhưng không đi tới được từ gốc trong đồ thị của SBOM |

**Mục thừa** (có trong SBOM, không có trong tham chiếu):

| Nhãn | Ý nghĩa |
|---|---|
| X-scope | ngoài scope đã chọn |
| X-sibling | module cùng dự án |
| X-variant | biến thể classifier của thành phần có trong tham chiếu |
| X-other | còn lại |

### 3.2 Biến thể và quét

Mỗi bản phát hành có 8 biến thể:

| Biến thể | Nội dung |
|---|---|
| `pub` | SBOM nguyên trạng |
| `canon` | cùng thông tin, chuẩn hoá cách ghi (purl chuẩn, điền trường version) |
| `ref` | tham chiếu |
| `fixD1`, `fixD2`, `fixD3` | sửa bằng oracle một loại thiếu hụt |
| `fixD23` | sửa định danh và phiên bản cùng lúc (cho thành phần mang cả hai nhãn) |
| `fixall` | sửa tất cả |

D1 loại trừ D2/D3 trên cùng thành phần (thành phần vắng thì không có định danh hay phiên bản để sửa), nên các tổ hợp trên là đủ
để quy nguyên nhân cho mọi cảnh báo.

Tổng cộng 2.840 tệp biến thể (355 bản × 8, cả pilot), quét bằng 3 scanner (8.520 lượt). Kết quả lưu theo hash nội dung, nên các tệp trùng nhau chỉ quét một
lần.

Cảnh báo được định danh bằng cặp *(groupId:artifactId, mã lỗ hổng chuẩn)*. Mã chuẩn hợp nhất alias CVE/GHSA/OSV trên DB OSV Maven.
Cảnh báo trên chính artifact gốc bị loại.

- **Cảnh báo thật:** cảnh báo scanner T tìm thấy trên `ref`.
- **Mất:** có trên `ref`, không có trên `pub`.
- **Thừa:** có trên `pub`, không có trên `ref`.

Mỗi scanner chỉ so với chính nó, nên khác biệt giữa các DB không bị tính thành lỗi SBOM.

**Quy nguyên nhân cho mỗi cảnh báo bị mất** (`study/analyze.py`, hàm `attribute`). Phân loại và quy nguyên nhân là hai bước
tách riêng: nhãn mô tả dữ liệu, còn nguyên nhân được xác định bằng thí nghiệm sửa trên các tổ hợp nhãn của thành phần.

| Kết quả | Nghĩa |
|---|---|
| `D1` / `D2` / `D3` | chỉ sửa loại đó là đủ |
| `D2\|D3` | sửa loại nào một mình cũng đủ |
| `D2&D3` | chỉ sửa cả hai cùng lúc mới đủ |
| `none` | sửa các nhãn của thành phần không làm cảnh báo xuất hiện lại |

Khi cộng theo loại thiếu hụt, mỗi cảnh báo được chia theo giá trị Shapley trên các tổ hợp sửa (tổng bằng 1, nên thành phần hai nhãn
không bị đếm hai lần). **Quy tắc khớp theo tên:** nếu sau khi sửa mà thành phần vẫn không có phiên bản (D3-missing hoặc D3-range
chưa được sửa), cảnh báo scanner báo ra trên nó **không** được tính là khôi phục. Đó là khớp theo tên, vì một số scanner báo mọi
advisory có dải bao phủ mọi phiên bản (mục 6.1).

**Cơ chế** được xác định bằng bằng chứng về dữ liệu cộng với bằng chứng can thiệp, không dựa vào việc có cảnh báo thừa đi kèm:

| Cơ chế | Điều kiện về dữ liệu | Bằng chứng can thiệp |
|---|---|---|
| M-bỏ qua | thông tin có trong file ở vị trí hoặc dạng khác (D2-purlform, D3-purlonly, D3-fieldonly) | `canon` tìm lại được |
| M-sai | loại cần sửa mang dữ liệu sai (D3-wrong, D2-group) | thay giá trị đúng thì tìm lại được |
| M-vắng | loại cần sửa mang dữ liệu vắng (D1, thiếu groupId/purl, D3-missing, D3-range) | biến thể sửa tìm lại được |
| M-khác | | không biến thể nào tìm lại được |

Khi phải sửa hai loại cùng lúc, cơ chế ghép lại, ví dụ `M-absent+M-wrong` (thiếu groupId và sai phiên bản).

### 3.3 Ước lượng

- Tỷ lệ có trọng số theo tầng.
- Khoảng tin cậy 95%: bootstrap theo **dự án** (B = 1000), vì các module của cùng dự án dùng chung cấu hình build và không độc lập.
- "Shipped" = scope compile, runtime, shaded. `provided` (container cung cấp) được báo cáo riêng.

### 3.4 Khác so với thiết kế ban đầu

- Không dùng `jarpkginfo` của JBomAudit; dùng bộ phân tích constant pool riêng, cùng ý tưởng (chỉ xác nhận có mặt, không có phiên
  bản).
- Chưa chạy Dependency-Track, matcher `vera/vuln.py` và bộ SPDX của Kishimoto. Ba scanner cho kết quả mất cảnh báo giống hệt
  nhau, nên thêm scanner thứ tư khó làm đổi kết luận RQ1–RQ2.
- Thí nghiệm suy giảm có kiểm soát (mục 7.5 khảo sát) được làm ở dạng thu gọn: 5 loại lỗi định danh/phiên bản, gồm cả lỗi kết hợp,
  tiêm vào 15 SBOM thật (mục 6.1). Mục đích là kiểm tra cách quy nguyên nhân, không phải ước lượng tần suất.
- Sau phản biện ngày 28/11/2026, thiết kế được làm chặt ở ba điểm: cho phép nhiều nhãn trên một thành phần và quy nguyên nhân bằng
  sửa kết hợp; M-sai không dựa vào cảnh báo thừa; D3 tách theo nơi chứa phiên bản. Toàn bộ inventory, quét và phân tích được chạy
  lại. Trên dữ liệu thật, các con số RQ1–RQ4 không đổi vì không thành phần nào mang nhiều nhãn.
- Phân tích "nhãn khẳng định (POM + bytecode)" làm kết quả chính được thay bằng việc **ghi mức tin cậy theo từng cảnh báo** (mục
  5.3). Lý do: nhãn D1 phần lớn đến từ khác biệt môi trường, nên điều quyết định là phân loại nguyên nhân (mục 4), không phải độ
  tin cậy bytecode.

## 4. Kiểm tra thủ công nhãn

Lấy mẫu phân tầng theo loại nhãn, đọc bằng chứng cho từng mục:
- đường dẫn trong cây Maven;
- POM phát hành có nhắc tới artifact không;
- profile trong chuỗi POM cha;
- công cụ và mục tiêu sinh SBOM.

Mỗi mục được xếp vào một trong các kết luận sau:

| Kết luận | Ý nghĩa |
|---|---|
| `gap` | lỗi thật của SBOM so với chính build của nó |
| `env` | khác biệt do môi trường build: profile, classifier, `dependencyManagement` lúc build |
| `scope` | quy ước scope |
| `variant` | biến thể classifier |
| `pipeline` | nhãn sai do pipeline của nghiên cứu này |
| `unclear` | chưa kết luận được |

Vòng 1 có 50 mục. **Vòng 2 có 30 mục mới**, lấy sau khi đã sửa lỗi của vòng 1 và loại các mục đã kiểm tra
(`data/study/audit_sample.csv`, bằng chứng trong `data/study/audit_evidence_round{1,2}.md`).

| Nhãn | gap | env | scope | variant | pipeline | unclear | Tổng |
|---|---|---|---|---|---|---|---|
| D1 | 5 | 5 | 0 | 0 | 2 (v1) | 0 | 12 |
| D2-group | 0 | 0 | 0 | 0 | 1 (v1) | 0 | 1 |
| D3-wrong | 0 | 10 | 2 | 0 | 0 | 0 | 12 |
| X-other | 7 | 6 | 0 | 0 | 3 (2 v1, 1 v2) | 1 | 17 |
| X-scope | 3 | 3 | 7 | 0 | 0 | 0 | 13 |
| X-sibling | 12 | 0 | 0 | 0 | 0 | 0 | 12 |
| X-variant | 0 | 0 | 0 | 13 | 0 | 0 | 13 |
| **Tổng** | 27 | 24 | 9 | 13 | 6 | 1 | 80 |

**Lỗi pipeline tìm được ở vòng 1 (đã sửa, chạy lại toàn bộ inventory và phân tích):**
1. Scope của nút con nằm dưới đường dẫn `test`/`provided` bị lấy theo nút con thay vì theo đường dẫn.
2. D2-group so khớp nhầm hai thư viện khác nhau trùng artifactId (`asm:asm` và `org.ow2.asm:asm`). Nay D2-group đòi hỏi trùng cả
   phiên bản.
3. Plugin đời cũ ghi scope trong tên công cụ (`makeBom compile+provided+runtime+system`) mà pipeline chưa đọc.

Hai mục pipeline còn lại là giới hạn của tham chiếu dựa trên POM: gói `.deb`, và artifact shaded dùng
`dependency-reduced-pom.xml`.

**Vòng 2: 1/30 nhãn sai do pipeline** (khoảng Wilson 95%: 0,6%–16,7%), không có nhãn D nào sai.

**Đọc kết quả:**
- **D3-wrong không phải lỗi generator:** 10/12 là khác biệt môi trường, 2 là quy ước `provided`.
- **D1 chia đôi** giữa lỗi thật (shaded, Gradle) và môi trường.
- **X-sibling** đều là lỗi thật của plugin đời cũ: SBOM của một module liệt kê module anh em không phải phụ thuộc.

Vì nhãn tự động không phân biệt được *gap* với *env*, mục 5 tách nguyên nhân thủ công cho **mọi** bản phát hành mất cảnh báo
(`study/summarize.py`, bảng `CAUSES`).

## 5. RQ1 – Mức độ

### 5.1 Tần suất thiếu hụt (mẫu chính, 19.045 thành phần tham chiếu)

| Nhãn | Thành phần | Tỷ lệ | Số bản phát hành |
|---|---|---|---|
| khớp | 18.492 | 97,1% | 313 |
| D1 vắng | 379 | 2,0% | 27 |
| D2 định danh | 0 | 0% | 0 |
| D3 phiên bản (toàn bộ là D3-wrong) | 109 | 0,6% | 20 |
| D4-unreach | 65 | 0,3% | 8 |

- 248/379 thành phần D1 thuộc 3 bản ORC (khác biệt môi trường), 48 thuộc groovy-all.
- **Không có** D2 hay D3-thiếu/giữ chỗ/dải: mọi mục có purl Maven và phiên bản cụ thể. Điều này trái với SBOM do Syft sinh từ mã
  nguồn (`UNKNOWN` cho phiên bản do POM cha quản lý; xem mục 2.1 khảo sát).

**Mục thừa** (23.337 mục SBOM, 4.671 không có trong tham chiếu):

| Loại | Mục | Số bản | Ghi chú |
|---|---|---|---|
| X-other | 2.320 | 66 | 1.322 mục từ plugin < 2.7.4 (54 bản, 17% mẫu) |
| X-scope | 1.611 | 110 | |
| X-sibling | 418 | 25 | 360 mục từ plugin < 2.7.4 |
| X-variant | 322 | 44 | |

### 5.2 Recall cảnh báo

| Scanner | Cảnh báo thật | Mất | Thừa | Recall (`pub`) | Recall shipped | Bản có mất | Thừa / thật |
|---|---|---|---|---|---|---|---|
| osv-scanner | 7.097 | 401 | 1.999 | 92,8% [80,0; 99,6] | 96,3% [90,3; 99,6] | 3,9% [1,2; 7,2] | 32,7% [19,6; 48,4] |
| Grype | 7.198 | 401 | 2.031 | 92,9% [80,2; 99,6] | 96,4% [90,4; 99,6] | 3,9% [1,2; 7,2] | 32,8% [19,5; 48,4] |
| Trivy | 7.080 | 401 | 1.992 | 92,8% [80,0; 99,6] | 96,3% [90,3; 99,6] | 3,9% [1,2; 7,2] | 32,7% [19,6; 48,4] |

- Số cảnh báo thật khác nhau giữa scanner (7.080–7.198) vì DB khác nhau, nhưng **tập cảnh báo bị mất giống hệt nhau**.
- `fixall` đưa recall về 100% với cả ba scanner, tức không có mất mát nào ngoài các nhãn D.
- Khoảng tin cậy rộng vì phần mất dồn vào một dự án (ORC).

**Theo cách sửa:**

| Biến thể | Cảnh báo tìm lại (mỗi scanner) |
|---|---|
| `fixD1` | 371 |
| `fixD3` | 30 |
| `fixD2` | 0 |
| `canon` | 0 |

### 5.3 Phân tách theo nguyên nhân

Mỗi bản phát hành mất cảnh báo được gán nguyên nhân sau khi đọc bằng chứng (`results/study/main_sum_loss_releases.csv`). Số liệu
dưới đây là của osv-scanner; Grype và Trivy giống hệt.

| Bản phát hành | Nguyên nhân | Mất | Shipped | Nhãn | Bằng chứng |
|---|---|---|---|---|---|
| orc-core 1.7.10 | env | 113 | 0 | D1, D3-wrong | POM cha có profile `java17` (`<jdk>[17,)</jdk>`): JDK ≥ 17 nhận hadoop 3.3.4, SBOM ghi hadoop 2.2.0 |
| orc-shims 1.7.10 | env | 114 | 0 | D1, D3-wrong | như trên (SBOM ghi hadoop 2.7.3) |
| orc-examples 1.7.8 | env | 113 | 113 | D1, D3-wrong | như trên |
| hbase-metrics-api 2.5.6-hadoop3 | env | 15 | 15 | D1, D3-wrong | POM `-hadoop3` (flattened) giải ra phiên bản cũ hơn classpath lúc build |
| hbase-rsgroup 2.5.10-hadoop3 | env | 13 | 13 | D1, D3-wrong | như trên |
| isy-web 6.0.2 | env | 8 | 8 | D3-wrong | phiên bản ghim bằng `dependencyManagement` lúc build; người dùng nhận commons-beanutils 1.7.0 qua tomahawk20 |
| parquet-avro 1.14.0 | chưa rõ | 1 | 1 | D3-wrong | avro 1.11.3 kéo jackson 2.14.2, SBOM ghi 2.17.0 |
| groovy-all 5.0.0-alpha-9 | **gap** | 16 | 16 | D1 | SBOM Gradle **rỗng** (0 thành phần); POM khai báo 21 module groovy |
| avro-tools 1.11.2 | **gap** | 6 | 6 | D1 | jline 3.9.0 gộp vào JAR, không có trong SBOM |
| jakarta.mail 2.0.3 (Angus) | **gap** | 1 | 1 | D1 | `org.eclipse.angus:smtp` gộp vào JAR |
| scg-server 0.80.0 | **gap** | 1 | 1 | D1 | guava gộp vào JAR |

**Tổng theo nguyên nhân (mỗi scanner):**

| Nguyên nhân | Cảnh báo mất | Trong đó shipped | Số bản |
|---|---|---|---|
| env | 376 | 149 | 6 |
| gap | 24 | 24 | 4 |
| chưa rõ | 1 | 1 | 1 |

**Recall khi chỉ tính lỗi thật của SBOM (gap):**

| Chỉ số | Giá trị |
|---|---|
| Recall tất cả scope | **99,6% [98,7; 100]** |
| Recall shipped | **99,5% [98,5; 100]** |
| Bản phát hành có mất cảnh báo do gap | **1,5% [0,3; 3,0]** |

Mức tin cậy bytecode của 401 cảnh báo bị mất: code 296, nocode 91, shaded 8, noclass 6. Phần lớn rơi vào thành phần mà code của
artifact thực sự dùng.

**Nhận xét.** Trường hợp ORC đáng chú ý: cùng một POM đã phát hành, người dùng chạy JDK 17 nhận hadoop 3.3.4 cùng khoảng 340
cảnh báo, người dùng chạy JDK 8 nhận hadoop 2.x. SBOM không sai với build của nó, nhưng **không mô tả đúng thứ mọi người dùng
nhận được**. Đây là loại khác biệt mà các tiêu chí đủ trường không thể phát hiện.

## 6. RQ2 – Cơ chế

| Cơ chế | Cảnh báo (mỗi scanner) | Tỷ lệ |
|---|---|---|
| M-vắng (quy nguyên nhân `D1`) | 371 | 92,5% |
| M-sai (quy nguyên nhân `D3`, nhãn D3-wrong) | 30 | 7,5% |
| M-bỏ qua | 0 | 0% |
| M-khác | 0 | 0% |

Trên dữ liệu thật **không thành phần nào mang nhiều nhãn** (không có D2, và D3-wrong không đi cùng D4). Vì vậy không có kết quả
`D2|D3` hay `D2&D3`, và phần chia Shapley trùng với cách đếm theo nhãn: D1 371, D3 30. Cách quy nguyên nhân cho thành phần nhiều
nhãn được kiểm tra bằng thí nghiệm có kiểm soát ở mục 6.1.

- **M-bỏ qua bằng 0** với cả ba scanner: `canon` cho đúng recall như `pub`, và số gói scanner đọc được bằng số mục trong SBOM
  (chênh lệch đếm gói = 0 ở mọi bản). Với SBOM Maven do plugin CycloneDX tạo, scanner dùng hết dữ liệu có trong file; mọi mất mát
  nằm ở *nội dung* SBOM. Kết luận này khác với SVS-TEST, vốn đo trên SBOM tự tạo có định dạng khó.
- **M-sai không cần cảnh báo thừa đi kèm.** Trong 30 cảnh báo M-sai, **16 cái (53%) không có cảnh báo thừa nào trên cùng thành
  phần**: phiên bản ghi trong SBOM không có advisory, nên chỉ có bỏ sót. Ví dụ isy-web ghi commons-fileupload 1.5, trong khi người
  dùng nhận 1.2.1 cùng 6 lỗ hổng. Quy tắc "mất đi kèm thừa" trong bản đề cương đầu sẽ phân loại sai hơn một nửa số này. 14 cái còn
  lại có cảnh báo thừa, ví dụ jackson-databind của hbase (phiên bản trong SBOM khớp sang advisory khác). Tổng cộng D3-wrong gây 59
  cảnh báo thừa trên 6 bản.

### 6.1 Thí nghiệm có kiểm soát: lỗi kết hợp và nơi chứa phiên bản

Dữ liệu thật không có thành phần nhiều nhãn hay phiên bản nằm lệch chỗ, nên cách quy nguyên nhân được kiểm tra bằng lỗi tiêm vào
(`study/combo.py`):
- lấy 15 bản phát hành thật (mỗi dự án 1 bản) không mất cảnh báo nào;
- chọn 162 thành phần mà cả ba scanner đều tìm ra cảnh báo;
- tiêm một trong 5 loại lỗi vào mỗi thành phần, đổi bom-ref thành mã ẩn danh (plugin dùng purl làm bom-ref);
- chạy pipeline **không sửa gì**: gán nhãn → biến thể sửa → 3 scanner → quy nguyên nhân.

| Lỗi tiêm | Nhãn pipeline gán | Kết quả quy nguyên nhân | osv | Grype | Trivy |
|---|---|---|---|---|---|
| D2: bỏ groupId và purl | D2-nogroup, D2-nopurl | mất, `D2`, M-vắng | 151 | 151 | 151 |
| D23: `{"name": …, "version": "UNKNOWN"}` | D2-nogroup, D2-nopurl, D3-missing | mất, **`D2&D3`**, M-vắng | 98 | 98 | 98 |
| D3: version `UNKNOWN`, purl không có phiên bản | D3-missing | mất, `D3`, M-vắng | 114 | 164 | 164 |
| | | tìm thấy nhưng chỉ khớp theo tên | 51 | 0 | 0 |
| D3field: phiên bản chỉ ở trường `version` | D3-fieldonly | vẫn tìm thấy | 116 | 123 | 0 |
| | | mất, `D3`, **M-bỏ qua** | 0 | 0 | 115 |
| D3purl: phiên bản chỉ trong purl | D3-purlonly | vẫn tìm thấy | 138 | 138 | 138 |

**Đọc kết quả:**
1. **Pipeline gán đúng nhãn cho cả 162 thành phần**, kể cả thành phần ba nhãn của lỗi D23. Trước khi sửa, quy tắc khớp đòi trùng
   phiên bản khi thiếu groupId, nên thành phần này bị gán D1 (vắng).
2. **Lỗi kết hợp cần sửa kết hợp:** với lỗi D23, sửa riêng định danh hay riêng phiên bản đều không đủ; chỉ `fixD23` đưa cả 98
   cảnh báo trở lại (Shapley: D2 49, D3 49 mỗi scanner). Nếu ép mỗi cảnh báo vào một loại, kết quả sẽ tuỳ vào thứ tự thử sửa.
3. **Cùng là "thiếu trường version" mà hai cơ chế khác nhau:** khi phiên bản không có ở đâu, đó là M-vắng ở cả ba scanner. Khi
   phiên bản chỉ còn trong trường `version`, Grype và osv vẫn đọc được, còn **Trivy mất toàn bộ 115 cảnh báo**: bản chuẩn hoá
   (cùng thông tin) tìm lại được, nên đây là **M-bỏ qua**, một lỗi của scanner chứ không phải của SBOM. Nếu chỉ đếm số trường
   version trống, hai trường hợp này bị gộp làm một.
4. **Khớp theo tên phải loại ra.** Trên thành phần không có phiên bản, osv vẫn báo 51 cảnh báo đúng nhưng kèm **170 cảnh báo
   thừa**: nó báo cả advisory mà dải ảnh hưởng bao phủ chuỗi `UNKNOWN`. Grype trên bản chuẩn hoá (bỏ trường `version` giữ chỗ)
   cũng báo 27 cảnh báo đúng và 79 thừa. Với lỗi D23, sửa riêng định danh đã đủ để osv "tìm lại" 55 cảnh báo theo cách này. Theo
   quy tắc khớp theo tên (mục 3.2), các trường hợp này không được tính là khôi phục hay M-bỏ qua, nên ba scanner cho cùng kết luận
   `D2&D3`.

## 7. RQ3 – Thiếu cạnh và lọc theo đường dẫn

- Cả 323 SBOM đều có đồ thị phụ thuộc.
- 65 thành phần (8 bản) có mặt nhưng không đi tới được từ gốc (D4-unreach).
- 3 bản có tỷ lệ mục mồ côi > 0,5: odl-jolokia, flink-ml-tests, sonar-cloudformation-plugin.

So hai quy trình lọc:

| Quy trình | Cảnh báo thật bị loại nhầm (osv) |
|---|---|
| Thế giới đóng: loại cảnh báo nếu không có đường từ gốc | 53 / 6.696 (0,8%), trên 2 bản |
| Luật *No Edges*: đồ thị có tỷ lệ mồ côi > 0,5 thì coi là "không biết", không loại | 32, chỉ còn cyclonedx-gradle-plugin 1.3.0 |

Với luật *No Edges*:
- sonar-cloudformation-plugin (mồ côi 0,667) được giữ đủ 21 cảnh báo;
- cyclonedx-gradle-plugin 1.3.0 vẫn bị loại nhầm 32 cảnh báo: tỷ lệ mồ côi chỉ 0,115, nhưng phần thiếu cạnh rơi đúng vào các
  thành phần có lỗ hổng.

Grype và Trivy có cùng 53 và 32. Kết luận: thiếu cạnh **hiếm** trên SBOM Maven, nhưng khi có thì một ngưỡng mức tài liệu không đủ;
cần xét đến từng thành phần.

## 8. RQ4 – Báo cáo phạm vi kiểm tra v0

Báo cáo cho mỗi bản phát hành gồm:
- trạng thái từng mục: đã đối chiếu, một phần, chưa đối chiếu được, ngoài phạm vi;
- tín hiệu mức tài liệu: đồ thị suy biến, có khai báo scope không, có phải aggregate không;
- hai kiểm tra chéo dùng dữ liệu công khai trên registry: phụ thuộc trực tiếp trong POM vắng khỏi SBOM, và thành phần shaded
  trong JAR vắng khỏi SBOM.

Ví dụ thật (`python -m study.coverage`, lưu ở `data/study/coverage/<key>.json`):

> **org.apache.avro:avro-tools:1.11.2** — 106 mục, đã đối chiếu 106 · Khai báo trong POM nhưng vắng: `org.slf4j:slf4j-log4j12`
> · Gộp trong JAR nhưng vắng: `org.jline:jline-builtins@3.9.0`, `org.jline:jline-reader@3.9.0`, … (9 mục)
>
> **org.apache.groovy:groovy-all:5.0.0-alpha-9** — 0 mục · Khai báo trong POM nhưng vắng: 21 module `org.apache.groovy:*` ·
> SBOM không khai báo scope

### 8.1 Mức bản phát hành

Nhãn dương: bản có mất cảnh báo (11 bản) hoặc mất cảnh báo shipped (9 bản).

| Tín hiệu | AUROC (mất bất kỳ) | AUROC (mất shipped) | Spearman với tỷ lệ mất |
|---|---|---|---|
| Tỷ lệ mục chưa đối chiếu (chỉ file) | 0,500 | 0,500 | — (hằng số 0) |
| + POM thiếu | 0,548 | 0,568 | 0,061 |
| + POM thiếu + JAR shaded thiếu | **0,642** | **0,684** | 0,176 |
| sbomqs (điểm tổng, đảo dấu) | 0,594 | 0,643 | 0,059 |
| sbomqs hồ sơ NTIA | 0,502 | 0,540 | 0,003 |
| Chênh lệch số gói scanner đọc so với số mục | 0,502 | 0,502 | — (bằng 0 mọi nơi) |

**Gắn cờ và số bản mất cảnh báo bắt được**, theo nguyên nhân (mục 5.3):

| Cờ | Số bản bị gắn cờ / 323 | Bắt được (gap, 4 bản) | Bắt được (env, 6 bản) |
|---|---|---|---|
| POM thiếu phụ thuộc trực tiếp | 29 | 2 | 0 |
| JAR có shaded vắng khỏi SBOM | 3 | 3 | 0 |
| **POM hoặc JAR** | **31** | **4** | 0 |
| sbomqs dưới trung vị | 161 | 4 | 1 |
| NTIA dưới trung vị | 161 | 3 | 1 |
| Chuỗi POM cha có profile phụ thuộc môi trường | 96 | 0 | 3 |

### 8.2 Mức cảnh báo

- **Theo mục trong SBOM:** cả 23.337 mục đều "đã đối chiếu", gồm cả 13 mục mang cảnh báo bị mất do D3-wrong. Báo cáo mức mục chỉ
  dựa trên file **không thể** chỉ ra cảnh báo nào bị mất: thứ bị thiếu không nằm trong file, còn phiên bản sai thì trông hoàn toàn
  hợp lệ.
- **Cảnh báo mất do D1 (371 mỗi scanner):**
  - kiểm tra JAR chỉ đúng 8 cảnh báo, đúng bằng toàn bộ phần shaded;
  - kiểm tra POM trực tiếp chỉ đúng 0 cảnh báo, vì cảnh báo nằm trên phụ thuộc *bắc cầu* (ví dụ jackson-databind của groovy-all);
  - kiểm tra POM vẫn gắn cờ đúng *bản phát hành*.

**Kết luận RQ4:**
1. Điểm đủ trường (NTIA) gần như ngẫu nhiên với việc mất cảnh báo trên SBOM Maven. sbomqs khá hơn một chút nhưng gắn cờ một nửa mẫu.
2. Kiểm tra chéo với POM và JAR công khai là tín hiệu tốt nhất cho lỗi thật của SBOM: bắt 4/4 bản, chỉ gắn cờ 9,6% mẫu, precision
   4/31 = 13%. Phần lớn cờ dư là phụ thuộc trực tiếp vắng khỏi SBOM nhưng không có lỗ hổng.
3. Khác biệt môi trường cần một tín hiệu khác. Cờ "có profile phụ thuộc môi trường" bắt 3/6 nhưng gắn cờ 96 bản, quá thô.

## 9. Pilot (32 bản Apache/Vert.x)

| Chỉ số | Giá trị |
|---|---|
| Thành phần khớp | 738/744 (99,2%) |
| Recall tất cả scope | 94,2–94,3% (cả ba scanner) |
| Recall shipped | 100% |
| Cảnh báo thừa / thật | 5,0–7,0% |
| D4 lọc nhầm | không có |

Toàn bộ 22 cảnh báo bị mất là D3-wrong trên jackson `provided` của parquet-hadoop (1.15.1 và 1.18.2): phiên bản do
`dependencyManagement` lúc build quyết định. Pilot vì vậy cho thấy SBOM do Apache sinh bằng plugin mới gần như khớp hoàn toàn với
tham chiếu. Mẫu chính khác ở chỗ có nhiều plugin đời cũ, SBOM aggregate và dự án ngoài Apache.

## 10. Hạn chế và mối đe doạ tính hợp lệ

**Tính hợp lệ của cấu trúc (construct):**
- *R_ref* là góc nhìn người dùng của POM đã phát hành trong **một** môi trường cố định: JDK 17, Maven 3.9.11, profile mặc định.
  Nó không phải "sự thật" về classpath lúc build. Ví dụ ORC cho thấy kết quả phụ thuộc vào JDK của người dùng. Báo cáo này vì vậy
  tách *gap* khỏi *env* bằng tay thay vì gộp chung thành "SBOM sai".
- Tham chiếu dựa trên POM không mô tả đúng gói `.deb`/`war` hay artifact shaded có `dependency-reduced-pom.xml` (2 lỗi pipeline
  còn lại trong kiểm tra thủ công).
- Lớp bytecode chỉ xác nhận có mặt. D1 mức `nocode` có thể là thư viện không được dùng.

**Tính hợp lệ bên trong (internal):**
- Phân loại nguyên nhân (gap/env) và kiểm tra thủ công do một người thực hiện, chưa có người thứ hai mã hoá độc lập. Bảng `CAUSES`
  ghi bằng chứng cho từng bản để có thể kiểm tra lại.
- Nhãn tự động sai khoảng 1/30 sau khi sửa (khoảng tin cậy rộng, tới 16,7%).

**Tính hợp lệ bên ngoài (external):**
- 37/360 bản bị loại, phần lớn ở tầng *lệch* (31/120). Những SBOM khó nhất (aggregate, BOM, POM cha không tải được) vắng mặt, nên
  tần suất khác biệt có thể bị **đánh giá thấp**.
- Giới hạn 4 artifact mỗi dự án khiến ước lượng đại diện cho tổng thể cân bằng theo dự án.
- Phần mất cảnh báo dồn vào 11 bản (4 bản gap), nên thứ hạng giữa các loại thiếu hụt nhạy với vài dự án. Khoảng tin cậy bootstrap
  theo dự án phản ánh điều này.
- Chỉ có Maven; 312/323 SBOM do cyclonedx-maven-plugin tạo, chỉ 11 do Gradle; không có SPDX.

**Tính hợp lệ của kết luận (conclusion):**
- Cảnh báo định danh theo g:a + mã lỗ hổng chuẩn. Khác biệt alias giữa các DB được hợp nhất bằng DB OSV Maven, nên có thể còn sót
  alias chưa hợp nhất. Ảnh hưởng nhỏ vì mỗi scanner chỉ so với chính nó.
- DB cố định ngày 26–27/11/2026. Số cảnh báo tuyệt đối sẽ đổi theo thời gian; tỷ lệ mất chỉ phụ thuộc vào thành phần.

## 11. Hệ quả cho bước thuật toán

| Phát hiện | Hệ quả |
|---|---|
| Không có D2, D3-thiếu và M-bỏ qua trên SBOM do plugin CycloneDX tạo | Sửa mức trường (VERA: điền purl/phiên bản) không có tác dụng với nhóm này; đối tượng phù hợp của VERA là SBOM sinh từ mã nguồn (Syft `UNKNOWN`), không phải SBOM Maven Central |
| Trivy chỉ đọc phiên bản từ purl; osv/Grype khớp theo tên khi không có phiên bản (thí nghiệm có kiểm soát) | Với SBOM sinh từ mã nguồn (Syft `UNKNOWN`), bước chuẩn hoá (chép phiên bản vào purl) và việc loại cảnh báo khớp theo tên có tác dụng trực tiếp; sửa mức trường phải xử lý định danh và phiên bản **cùng lúc** |
| Lỗi thật hiếm (1,5% bản) nhưng tập trung ở shaded và Gradle | Một bước **kiểm tra đầy đủ phía bên nhận** (POM trực tiếp + `pom.properties` trong JAR) rẻ, chính xác, áp dụng ngay được |
| Khác biệt môi trường chiếm 94% cảnh báo "mất" | Hướng mới: **đối chiếu theo môi trường**, phân giải POM đã phát hành dưới vài môi trường người dùng điển hình (JDK 8/11/17/21, classifier) rồi báo phần chênh lệch và cảnh báo đi kèm. Cờ "profile phụ thuộc môi trường" hiện quá thô (96 bản) |
| Cảnh báo thừa gấp khoảng 5 lần cảnh báo mất | Lọc mục thừa theo scope và module anh em (plugin < 2.7.4, aggregate, BOM) giảm chi phí triage nhiều hơn là bổ sung mục thiếu |
| Thiếu cạnh hiếm nhưng tập trung | Lọc theo đường dẫn cần xét độ đầy đủ đồ thị cho từng thành phần, không chỉ theo ngưỡng mức tài liệu |
| Báo cáo phạm vi mức mục, chỉ dựa trên file, không có tín hiệu | Báo cáo phạm vi nên ở **mức tài liệu** và dựa trên **bằng chứng ngoài** (registry), không dựa trên đủ trường |

## 12. Tái lập

```bash
data/study/resume.sh                       # tải, dựng inventory, quét (bỏ qua phần đã có)
.venv/bin/python -m study.analyze main     # RQ1–RQ3 -> results/study/main_*.csv
.venv/bin/python -m study.coverage main    # RQ4     -> results/study/main_rq4_*.csv, data/study/coverage/
.venv/bin/python -m study.summarize main   # phân tách theo nguyên nhân -> results/study/main_sum_*.csv
.venv/bin/python -m study.audit summary    # kiểm tra thủ công -> results/study/audit_summary.csv
.venv/bin/python -m study.combo make --n 15  # thí nghiệm có kiểm soát: tiêm lỗi vào 15 SBOM thật
.venv/bin/python -m study.inventory combo && .venv/bin/python -m study.scan combo
.venv/bin/python -m study.combo report     # -> results/study/combo_*.csv
.venv/bin/python -m pytest tests/test_study_attribution.py   # nhãn nhiều lớp, quy nguyên nhân, khớp theo tên
```

Yêu cầu: Docker (container `study-mvn`); các công cụ trong `tools/bin` và DB trong `tools/cache` (không đưa lên git). Grype phải
chạy một tiến trình, đặt `GRYPE_DB_VALIDATE_BY_HASH_ON_START=false`, nếu không mỗi lần gọi mất khoảng 50 giây trên máy 7 GB RAM.
