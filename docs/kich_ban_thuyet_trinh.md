# Kịch bản thuyết trình — VERA: Khôi phục SBOM lỗi

> Khớp với [`slide_bao_ve_VERA.pptx`](slide_bao_ve_VERA.pptx) (30 slide: 25 slide chính + 5 phụ lục) và [`thuyet_trinh_outline.md`](thuyet_trinh_outline.md).
> Mọi số liệu là **kết quả trên tập test** (78 SBOM), đã chấm lại bằng matcher đã sửa; nguồn ở chân mỗi slide.
> Ký hiệu: **[▶]** = bấm sang slide/hiệu ứng tiếp · *[chỉ vào …]* = hành động trên màn hình · **in đậm** = nhấn giọng · “/” = ngắt nhẹ.
> Thời lượng phần nói ≈ 21 phút, demo ≈ 4–5 phút. Bản rút gọn ≈ 15 phút: xem “Ghi chú” ở cuối.

## Con số để thuộc

| Ý | Số liệu |
|---|---|
| Ví dụ mở đầu (crawl4ai) | scanner thấy **0** lỗ hổng · thực tế **285** · SBOM lỗi 41 thư viện, thực tế 126 |
| SBOM thiếu lockfile bỏ sót | Maven 45/380 · npm 23/1.466 · PyPI 2/2.661 |
| Dữ liệu | 112 cặp SBOM · 12 container · 364k bản ghi OSV (12/11/2026) · 34 dev / 78 test · +24 repo hold-out |
| Kết quả chính (F1, n = 78) | gốc **0,24** → heuristic 0,31 → chạy lại npm/uv 0,43 → **VERA 0,60** (p = 0,003) |
| Hold-out (24 repo mới) | VERA **0,58** · chạy lại npm/uv 0,41 |
| Lỗ hổng High/Critical | recall 0,04 → **0,57** |
| Thời gian | VERA 2,8 s · chạy lại npm/uv 8,8 s mỗi SBOM |
| LLM hỏi thẳng (n = 36) | F1 0,25 · bịa 4,3–13,9% · VERA 0,66, bịa 0% |
| ReAct agent | F1 0,21–0,25 · 60–115k token/SBOM |
| Container mất distro (n = 24) | 0,48 → **0,65** (p = 0,005) · postgres 0 → 36/44 · verifier bác 3/10 |
| Ablation | bỏ ② 0,60 → **0,41** · bỏ ① 0,50 (Brier 0,25 → 0,56) · bỏ neo 0,61 (precision 0,74 → 0,67) |
| VUG | F1 ≈ 0,665 với **5,5** lần gọi AI so với **12** của thứ tự thường |
| Bản cải tiến (suy giảm nặng) | recall 0,60 → **0,72** · F1 hold-out 0,64 → **0,70** (p = 0,007) · có AI 0,67 → **0,71** |
| Tự kiểm tra | osv-scanner khớp **1.052/1.052** · đề xuất version của AI: 95% qua verifier, chỉ **47%** đúng |

---

## Slide 1 — Trang bìa  *(≈ 30 giây)*

Em xin chào thầy cô và các bạn.

Em là Hoàng Tấn Phúc. Hôm nay em xin trình bày đề tài: **“Khôi phục SBOM lỗi bằng suy luận theo thời gian và AI Agent có kiểm chứng”**. Phương pháp em đề xuất có tên là **VERA**.

Bài trình bày gồm bốn phần: đầu tiên là vấn đề — vì sao một báo cáo bảo mật “sạch” chưa chắc đã an toàn; tiếp theo là ý tưởng của VERA; sau đó là kết quả thực nghiệm trên dữ liệu thật, kèm phần tự kiểm tra và một phần demo công cụ; và cuối cùng là những bài học rút ra cùng hướng phát triển.

**[▶]**

---

# PHẦN 1 — MỘT BÁO CÁO “SẠCH” CHƯA CHẮC ĐÃ AN TOÀN

## Slide 2 — Phân đoạn Phần 1  *(≈ 10 giây)*

Em xin bắt đầu với phần thứ nhất: một báo cáo “sạch” / chưa chắc đã an toàn.

**[▶]**

---

## Slide 3 — Scanner báo “không có lỗ hổng” — nhưng thực tế có 285  *(≈ 50 giây)*

Trước hết, em xin giải thích ngắn gọn một khái niệm. **SBOM** — Software Bill of Materials — có thể hiểu là “danh sách nguyên liệu” của một phần mềm: phần mềm đó dùng những thư viện nào, ở version nào. Các công cụ quét lỗ hổng, hay còn gọi là **scanner**, sẽ đọc danh sách này rồi đối chiếu với cơ sở dữ liệu lỗ hổng để báo cho ta biết phần mềm có đang dùng thư viện nào có lỗ hổng hay không.

Hãy nhìn một ví dụ thật. Đây là **crawl4ai** — một dự án Python mã nguồn mở khá phổ biến.

*[chỉ vào số 0]* Khi đưa SBOM của dự án này cho scanner, kết quả là: **không** có lỗ hổng nào. Một báo cáo hoàn toàn sạch.

*[chỉ vào số 285]* Nhưng khi em dựng lại SBOM chuẩn từ lockfile — tức là danh sách những gì **thực sự được cài** — và quét lại, thì con số là **285 lỗ hổng**.

*[chỉ vào câu chốt]* Vậy, scanner im lặng / không phải vì phần mềm an toàn, mà vì **nó không nhìn thấy gì cả**. Đây chính là vấn đề em muốn giải quyết.

**[▶]**

---

## Slide 4 — Vì sao? SBOM chỉ ghi “khoảng version” và thiếu phụ thuộc gián tiếp  *(≈ 60 giây)*

Vậy tại sao lại có khoảng cách lớn như vậy?

*[chỉ vào cột trái — SBOM lỗi]* Bên trái là SBOM lỗi của crawl4ai. Nó chỉ liệt kê **41 thư viện**. Và trong đó, **80%** không ghi version cụ thể, mà chỉ ghi một **khoảng version** — ví dụ như `^4.17.0`, nghĩa là “bất kỳ version 4 nào từ 4.17.0 trở lên”. Ngoài ra, nó hoàn toàn **không có phụ thuộc gián tiếp** — tức là những thư viện mà thư viện của mình lại dùng tiếp.

*[chỉ vào cột phải — thực tế]* Bên phải là những gì thực sự đã được cài: **126 thư viện**, mỗi thư viện có **version chính xác**, ví dụ 4.18.2, và có đầy đủ phụ thuộc gián tiếp. Như vậy, SBOM lỗi đã **thiếu khoảng hai phần ba** số thư viện.

*[chỉ vào dòng cuối]* Trong khi đó, scanner hoạt động theo cách rất đơn giản: nó khớp **tên + version chính xác** với cơ sở dữ liệu lỗ hổng. Gặp một khoảng version, nó không biết khớp với cái gì. Gặp thư viện bị thiếu, nó không thể khớp. Kết quả là / không khớp được gì cả.

**[▶]**

---

## Slide 5 — Không phải ngoại lệ: SBOM thiếu lockfile bỏ sót gần hết lỗ hổng  *(≈ 50 giây)*

Có thể có người sẽ hỏi: crawl4ai có phải là một trường hợp đặc biệt không? Câu trả lời là **không**.

Em đã khảo sát trên 112 SBOM thật, thuộc ba hệ sinh thái lớn: npm của JavaScript, PyPI của Python và Maven của Java. Với những SBOM được sinh ra khi không có lockfile:

*[chỉ lần lượt vào từng dòng]*
- Với Maven, scanner chỉ tìm thấy **45 trên 380** lỗ hổng thật — khoảng 12%.
- Với npm, chỉ **23 trên 1.466** — khoảng 1,6%.
- Và với PyPI, chỉ **2 trên 2.661** — tức là gần như bằng không.

Em cũng xem xét thêm **85 SBOM thật do GitHub tự động sinh ra** từ tính năng dependency graph. Kết quả: chỉ khoảng **52 đến 80%** số thư viện có đủ thông tin để scanner quét được.

Nghĩa là, đây là một vấn đề **mang tính hệ thống**, chứ không phải một vài trường hợp lẻ tẻ.

**[▶]**

---

## Slide 6 — Câu hỏi: chỉ có SBOM lỗi trong tay, làm sao sửa đúng mà không bịa?  *(≈ 70 giây)*

Từ đó, câu hỏi nghiên cứu của em là: **nếu trong tay chỉ có một SBOM lỗi, làm sao để sửa nó cho đúng / mà không bịa ra thông tin?**

Hiện nay có ba hướng tiếp cận, nhưng mỗi hướng đều có hạn chế:

*[chỉ vào thẻ 1]* Thứ nhất là **chạy lại package manager** — npm hay uv — để sinh lại lockfile. Cách này cần có mã nguồn, cần dựng lại môi trường, và quan trọng nhất là phải chạy **đúng thời điểm** lockfile được tạo ra. Chạy hôm nay thì sẽ ra version của hôm nay, không phải version đã thực sự được cài trước đây. Trong thực tế, người nhận SBOM — ví dụ một bên mua phần mềm — thường không có mã nguồn.

*[chỉ vào thẻ 2]* Thứ hai là **hỏi thẳng AI**, tức là các mô hình ngôn ngữ lớn. Vấn đề là LLM có xu hướng **bịa** — bịa ra tên package hoặc version không hề tồn tại. Hiện tượng này đã được ghi nhận trong nghiên cứu tại USENIX Security 2025.

*[chỉ vào thẻ 3]* Thứ ba là **các công cụ hiện có**. Chúng chủ yếu dùng để đo chất lượng SBOM, hoặc gộp nhiều SBOM lại với nhau — nhưng **không suy luận** ra được phần thông tin bị thiếu.

*[chỉ vào dòng mục tiêu]* Vì vậy, mục tiêu của em là: **khôi phục SBOM chỉ từ chính nó**, và **mỗi sửa đổi đều phải có bằng chứng** và **mức tin cậy** đi kèm.

**[▶]**

---

# PHẦN 2 — Ý TƯỞNG CỦA VERA

## Slide 7 — Phân đoạn Phần 2  *(≈ 10 giây)*

Tiếp theo, em xin trình bày ý tưởng của phương pháp VERA.

**[▶]**

---

## Slide 8 — VERA: thuật toán làm phần chính, AI chỉ làm phần khó  *(≈ 60 giây)*

Đây là bức tranh tổng thể của VERA. Ý tưởng cốt lõi có thể tóm gọn trong một câu: **thuật toán làm phần chính, AI chỉ làm phần khó.**

*[đi theo mũi tên từ trái sang phải]*
Đầu vào là một SBOM lỗi.

Đầu tiên, nó đi qua **lõi thuật toán**, gồm ba bước: *[chỉ từng số]* một — **đoán version** cho những thư viện chỉ ghi khoảng; hai — **tìm lại phụ thuộc gián tiếp** bị thiếu; và ba — **nhận diện hệ điều hành** đối với container.

Phần nào mà thuật toán không giải quyết được — tức là bị **bế tắc** — thì mới được chuyển cho **AI**. Và điểm quan trọng: mọi câu trả lời của AI đều **luôn được kiểm chứng** trước khi được chấp nhận.

Đầu ra là một SBOM đã sửa, kèm theo **mức tin cậy**. *[chỉ dòng cuối]* Cụ thể, mỗi lỗ hổng tìm được sẽ được gắn một trong ba mức: **chắc chắn**, **có khả năng**, hoặc **có thể**. Nhờ vậy, người dùng biết nên ưu tiên xử lý lỗ hổng nào trước.

Bây giờ em sẽ đi vào từng ý tưởng.

**[▶]**

---

## Slide 9 — Ý tưởng ①: đoán version giống cách package manager đã chọn  *(≈ 90 giây)*

Ý tưởng thứ nhất: **đoán version theo đúng cách mà package manager đã chọn.**

Quan sát quan trọng là: khi gặp một khoảng version, package manager như npm sẽ cài **version mới nhất thoả mãn khoảng đó, tại thời điểm tạo lockfile.** Vậy nếu biết được lockfile được tạo vào ngày nào, ta sẽ biết chính xác version nào đã được cài.

Nhưng vấn đề là: **ta biết ngày tạo SBOM, còn ngày tạo lockfile thì không biết.** Em giả định lockfile có khả năng được tạo gần ngày tạo SBOM hơn là từ rất lâu trước đó, và dùng **phân phối mũ** để biểu diễn giả định này. Sau đó, VERA đối chiếu với lịch sử phát hành: nếu lockfile được tạo lúc version A còn là bản mới nhất thoả mãn yêu cầu, thì mô hình sẽ chọn A; nếu được tạo sau khi version B ra mắt và thay A, thì mô hình sẽ chọn B. **Xác suất của mỗi version chính là xác suất thời điểm tạo lockfile rơi vào khoảng mà version đó được chọn.**

*[chỉ vào hình]* Hình này được vẽ từ dữ liệu thật trên registry npm. Mỗi version có một khoảng thời gian mà nó là “version mới nhất”. Version nào chiếm khoảng thời gian càng dài, và càng gần ngày tạo SBOM, thì xác suất được chọn càng cao.

Ví dụ, với `express ^4.17.0`: VERA tính ra version **4.18.2 có xác suất 0,86**, version 4.18.1 có xác suất 0,10, phần còn lại chia cho các version khác.

*(Có thể lược nếu thiếu thời gian)* Ngoài ra, VERA còn tận dụng thông tin ngay trong yêu cầu version. Ví dụ, với `^4.18.2`, bản 4.18.2 phải đã tồn tại lúc tạo lockfile, nên lockfile không thể được tạo trước **ngày bản 4.18.2 ra mắt**. Em gọi cách dùng mốc này để thu hẹp khoảng thời gian cần xét là **“neo thời gian”**.

Và vì đây là xác suất, nên khi một lỗ hổng chỉ ảnh hưởng một số version, VERA cộng xác suất của các version đó lại — đó chính là cơ sở để gắn mức “chắc chắn / có khả năng / có thể” mà em vừa nói.

**[▶]**

---

## Slide 10 — Ý tưởng ② và ③: tìm lại phụ thuộc gián tiếp và hệ điều hành  *(≈ 100 giây)*

*[chỉ khối trái]* Ý tưởng thứ hai là **tìm lại phụ thuộc gián tiếp** — thành phần quan trọng nhất, như em sẽ chứng minh ở phần kết quả.

SBOM lỗi chỉ có những thư viện khai báo trực tiếp. VERA lấy đồ thị phụ thuộc từ **deps.dev**, nhưng em chỉ lấy **quan hệ** — thư viện nào cần thư viện nào, với khoảng version nào. Em **không** lấy version từ deps.dev, vì deps.dev tính version tại lúc nó thu thập dữ liệu, chứ không phải lúc SBOM được tạo. Thay vào đó, version của từng thư viện được **tính lại bằng chính mô hình thời gian ở ý tưởng thứ nhất, tại ngày của SBOM**. *(Có thể lược)* Với Maven, VERA còn đọc POM cha và BOM để giải các biến `${property}` và những version do parent quản lý.

*[chỉ khối phải]* Ý tưởng thứ ba áp dụng cho **container**. Với container, các gói của hệ điều hành chỉ có thể được quét đúng khi biết đó là hệ điều hành nào, phiên bản nào. Nếu SBOM mất thông tin này, mọi lỗ hổng ở tầng hệ điều hành đều bị bỏ sót.

- Với **Debian**, VERA xem version của một gói hệ thống tên là `base-files`, rồi dùng thông tin đó để suy ra container đang dùng bản Debian nào.
- Với **Alpine**, nếu chưa tìm được thông tin nhận diện rõ ràng, VERA xem **tên và version của nhiều gói trong container**, rồi đối chiếu với dữ liệu OSV của từng bản Alpine. Nếu nhiều gói cùng khớp với Alpine 3.17 hơn hẳn các bản khác, VERA có cơ sở nhận diện container dùng Alpine 3.17. Cách nhận diện bằng tập hợp nhiều gói như vậy được gọi là **“dấu vân tay”**.

Ví dụ, với image **ghost**, VERA nhận diện đúng là **Alpine 3.17**.

**[▶]**

---

## Slide 11 — Ý tưởng ④: chỉ gọi AI khi đáng, và kiểm tra mọi câu trả lời  *(≈ 80 giây)*

Ý tưởng thứ tư là cách VERA **dùng AI**. Có hai nguyên tắc: **chỉ gọi AI khi đáng**, và **kiểm tra mọi câu trả lời**.

*[đi theo sơ đồ]*
Sau khi lõi thuật toán chạy xong, vẫn còn một số chỗ thiếu. Với mỗi chỗ, VERA đặt câu hỏi: **“Nếu sửa chỗ này, kết luận về lỗ hổng có thay đổi không?”** Nếu không thay đổi, thì không cần gọi AI — vì có sửa cũng chẳng ảnh hưởng gì đến kết quả bảo mật. Những chỗ còn lại được **xếp ưu tiên theo lượng lỗ hổng có thể thay đổi** — chỗ nào ảnh hưởng nhiều thì làm trước. Em gọi tiêu chí này là VUG.

Sau đó, AI đưa ra **đề xuất**, và trong quá trình đó AI có quyền dùng các **công cụ tra cứu** registry, chứ không phải đoán mò.

Cuối cùng là bước quan trọng nhất: **kiểm chứng.** Mọi đề xuất của AI đều phải vượt qua ba câu hỏi: package hoặc version này **có thật sự tồn tại** trên registry không? Nó có **nằm đúng trong khoảng** đã khai báo không? Và nó có được **phát hành trước ngày tạo SBOM** không? Chỉ cần sai một điều, đề xuất bị bác.

*[chỉ vào số 39/733]* Trên toàn bộ thí nghiệm, đã có **39 trên 733** đề xuất định danh của AI bị verifier bác bỏ. Ví dụ, AI đã tự “sáng tác” ra tên package `@img/sharp_libvips_darwin_x64` — chỉ khác tên thật ở chỗ đổi dấu gạch ngang thành dấu gạch dưới. Một lỗi nhỏ, rất khó phát hiện bằng mắt, nhưng verifier đã chặn lại được.

Như vậy, dù AI có bịa, thì những thông tin bịa đó **không bao giờ lọt vào SBOM** đầu ra.

Một lưu ý: ở bản cải tiến, em còn **bỏ hẳn việc để AI đoán version**, chỉ giao cho AI các việc định danh. Lý do em sẽ nói ở phần tự kiểm tra.

**[▶]**

---

# PHẦN 3 — KẾT QUẢ TRÊN DỮ LIỆU THẬT

## Slide 12 — Phân đoạn Phần 3  *(≈ 10 giây)*

Sau đây là phần kết quả thực nghiệm trên dữ liệu thật.

**[▶]**

---

## Slide 13 — Thử nghiệm trên dữ liệu thật, so với 5 cách làm khác  *(≈ 80 giây)*

Về dữ liệu, em xây dựng một bộ dữ liệu đặt tên là **SBOM-RepairBench**:

*[chỉ từng số lớn]*
- **112 cặp SBOM thật** thuộc ba hệ sinh thái npm, PyPI và Maven. Mỗi cặp gồm một SBOM lỗi và một SBOM chuẩn được dựng từ lockfile, dùng làm đáp án. Cụ thể là 40 dự án npm, 40 dự án PyPI và 32 bản phát hành Maven.
- **12 container** chạy Debian và Alpine.
- Và cơ sở dữ liệu lỗ hổng là **OSV**, với khoảng **364 nghìn bản ghi**, chụp ngày 12/11/2026 để đảm bảo các kết quả có thể tái lập được.

Dữ liệu được chia làm hai phần: **34 SBOM dùng để tinh chỉnh tham số**, và **78 SBOM để kiểm tra**. Mọi tham số chỉ được chỉnh trên phần tinh chỉnh. Ngoài ra, em thu thêm **24 repo hold-out** *sau khi* đã đóng băng phương pháp — đây là phép thử độc lập, chưa từng được dùng để thiết kế hay tinh chỉnh.

VERA được so sánh với năm cách làm: **giữ nguyên** SBOM lỗi; một **heuristic** đơn giản là lấy version mới nhất theo ngày; **chạy lại npm/uv**; **hỏi thẳng LLM**; và một **ReAct agent** — tức là để AI tự suy nghĩ và tự gọi công cụ.

Thước đo chính là **F1 phát hiện lỗ hổng** — hiểu đơn giản: so với danh sách lỗ hổng thật, SBOM đã sửa giúp scanner tìm được bao nhiêu lỗ hổng đúng, và báo nhầm bao nhiêu. F1 bằng 1 là hoàn hảo. Bên cạnh đó em đo thêm **tỉ lệ bịa** và **chi phí**.

**[▶]**

---

## Slide 14 — VERA tìm lại phần lớn lỗ hổng bị che: F1 tăng từ 0,24 lên 0,60  *(≈ 80 giây)*

Đây là kết quả chính, trên SBOM lỗi tự nhiên của 78 dự án test.

*[chỉ lần lượt các cột, từ thấp đến cao]*
- Nếu **giữ nguyên SBOM lỗi**, F1 chỉ là **0,24**.
- Dùng **heuristic** lấy version mới nhất, F1 lên **0,31**.
- **Chạy lại npm/uv** — cách làm cần cả mã nguồn — đạt **0,43**.
- Và **VERA** đạt **0,60**, cao nhất trong tất cả các phương pháp.

*[chỉ vào các gạch đầu dòng bên phải]*
Thứ nhất, VERA tốt hơn cách chạy lại npm/uv với **p bằng 0,003** theo kiểm định Wilcoxon cặp, và kết quả vẫn giữ nguyên sau khi hiệu chỉnh Holm cho nhiều phép so sánh. Nghĩa là sự khác biệt này **có ý nghĩa thống kê**, không phải do may mắn. Và cần nhấn mạnh: VERA đạt được điều này **mà không cần mã nguồn**.

Thứ hai, với các lỗ hổng **nghiêm trọng** — mức High và Critical — tỉ lệ tìm thấy tăng từ **0,04 lên 0,57**. Đây là những lỗ hổng quan trọng nhất cần xử lý.

Thứ ba, VERA cũng **nhanh hơn**: trung bình **2,8 giây** mỗi SBOM, so với **8,8 giây** của cách chạy lại npm/uv.

*[chỉ dòng cuối]* Và kết quả này **lặp lại** trên 24 repo hold-out mà em thu sau khi đóng băng phương pháp: VERA đạt **0,58**, chạy lại npm/uv đạt 0,41.

**[▶]**

---

## Slide 15 — Để AI tự làm một mình thì kết quả kém hơn và bịa dữ liệu  *(≈ 70 giây)*

Một câu hỏi tự nhiên là: hiện nay AI rất mạnh, vậy tại sao không để AI tự làm hết?

*[chỉ vào biểu đồ]* Trên cùng 36 SBOM, nếu **hỏi thẳng LLM**, F1 chỉ đạt **0,25**, trong khi **VERA đạt 0,66.**

*[chỉ vào hai số lớn]* Nghiêm trọng hơn là chuyện **bịa dữ liệu.** Khi hỏi thẳng, LLM bịa ra từ **4,3 đến 13,9%** giá trị — tuỳ mô hình, em thử với cả Qwen3.6 và Claude Opus 5. Tức là cứ khoảng mười dòng thì có một dòng là tên package hoặc version không có thật. Trong bối cảnh bảo mật, đó là thông tin **rất nguy hiểm**, vì nó tạo cảm giác an toàn giả. Còn với VERA, tỉ lệ bịa là **0%** — nhờ verifier.

*[chỉ dòng cuối]* Em còn thử một cách tiếp cận mạnh hơn: **ReAct agent** — cho AI dùng **cùng bộ công cụ tra cứu** như VERA, để nó tự lên kế hoạch. Kết quả, F1 cũng chỉ đạt **0,21 đến 0,25**, trong khi tiêu tốn **60 đến 115 nghìn token** cho mỗi SBOM.

Bài học ở đây là: vấn đề không nằm ở chỗ AI có đủ công cụ hay không, mà ở chỗ **cấu trúc bài toán**. Khi thuật toán dẫn dắt, AI làm tốt hơn nhiều so với khi AI tự làm một mình.

**[▶]**

---

## Slide 16 — Đặt đúng chỗ, AI có ích: khôi phục hệ điều hành cho container  *(≈ 75 giây)*

Vậy AI có thực sự giúp ích gì không? Câu trả lời là **có — nếu đặt đúng chỗ.**

Thí nghiệm này dùng **24 mẫu container bị mất thông tin hệ điều hành.** *[chỉ biểu đồ]* Nếu chỉ dùng thuật toán, F1 đạt **0,48**. Khi thêm AI — có verifier đi kèm — F1 tăng lên **0,65**, và mức cải thiện này **có ý nghĩa thống kê**, với **p bằng 0,005**.

*[chỉ gạch đầu dòng]* Một ví dụ cụ thể: image `postgres:15.4-alpine3.18`. Ban đầu, scanner tìm được **0** lỗ hổng. Sau khi VERA cùng AI khôi phục đúng hệ điều hành, scanner tìm lại được **36 trên 44 lỗ hổng.**

Và verifier tiếp tục chứng minh vai trò của mình: nó đã **bác 3 trên 10** lần AI đề xuất bản phân phối sai — vì mâu thuẫn với dấu vân tay OSV. Em cũng xin nói thẳng: verifier này **bảo thủ**. Với image `redis`, nó đã bác nhầm một đề xuất đúng của AI, nên ca đó vẫn không cứu được.

Cũng cần nói rõ phạm vi: trên SBOM lỗi tự nhiên, AI **không thêm điểm** so với chỉ dùng thuật toán — vì thuật toán đã giải quyết gần hết. Còn trên SBOM bị suy giảm nặng, AI thêm khoảng 0,04 đến 0,08 điểm F1, nhưng **chưa đạt ý nghĩa thống kê** sau hiệu chỉnh. Chi tiết em để ở Phụ lục B. Như vậy, **container chính là nơi AI phát huy giá trị rõ nhất.**

**[▶]**

---

## Slide 17 — Thành phần quan trọng nhất: tìm lại phụ thuộc gián tiếp  *(≈ 60 giây)*

Để biết thành phần nào đóng góp nhiều nhất, em làm **thí nghiệm loại bỏ**: lần lượt bỏ từng thành phần ra khỏi VERA và xem kết quả thay đổi thế nào. Đây là trên 78 SBOM test; VERA đầy đủ đạt 0,60.

*[chỉ cột “bỏ ②”]* Khi bỏ **tìm lại phụ thuộc gián tiếp**, F1 **giảm mạnh từ 0,60 xuống 0,41.** Đây là thành phần **quan trọng nhất** — cũng hợp lý, vì như ta đã thấy ở crawl4ai, phần lớn thư viện bị thiếu chính là phụ thuộc gián tiếp.

*[chỉ cột “bỏ ①”]* Khi bỏ **mô hình đoán version theo thời gian**, F1 giảm xuống 0,50. Nhưng quan trọng hơn, **xác suất trở nên kém tin cậy gấp đôi** — chỉ số Brier tăng từ 0,25 lên 0,56. Nghĩa là các mức “chắc chắn / có khả năng” sẽ không còn đáng tin.

*[chỉ cột “bỏ neo”]* Khi bỏ **neo thời gian**, F1 gần như không đổi — còn nhỉnh hơn một chút, 0,61 — nhưng **báo động giả tăng lên**: precision giảm từ 0,74 xuống 0,67. Tức là neo không làm tăng F1, mà giúp người dùng đỡ mất thời gian kiểm tra những lỗ hổng không có thật. Em nói thẳng điều này thay vì khẳng định neo “tăng điểm”.

Như vậy, mỗi thành phần đều có vai trò riêng.

**[▶]**

---

## Slide 18 — Ưu tiên theo lỗ hổng: cùng kết quả với chưa tới nửa số lần gọi AI  *(≈ 50 giây)*

Kết quả tiếp theo liên quan đến **chi phí** sử dụng AI.

Ở ý tưởng thứ tư, em có nói VERA xếp ưu tiên các chỗ cần sửa **theo lượng lỗ hổng có thể thay đổi**. Thí nghiệm này kiểm tra xem việc ưu tiên đó có thực sự tiết kiệm không.

*[chỉ hai số lớn]* Kết quả: khi ưu tiên theo lỗ hổng, VERA chỉ cần khoảng **5,5 lần gọi AI** mỗi SBOM. Còn nếu xử lý theo thứ tự xuất hiện thông thường, cần khoảng **12 lần** — gấp hơn hai lần. Và cả hai cách **cùng đạt mức F1 tối đa khoảng 0,665**, trên 24 SBOM bị suy giảm nặng.

Tức là: **cùng một kết quả, nhưng chưa tới một nửa chi phí.** Em cũng xin lưu ý là mức cải thiện tuyệt đối về F1 ở đây nhỏ, vì thuật toán đã làm được phần lớn công việc; giá trị chính của VUG là **tiết kiệm chi phí**.

**[▶]**

---

## Slide 19 — Cải tiến: tìm lại thư viện bị xoá, đầy đủ hơn trên SBOM hỏng nặng  *(≈ 85 giây)*

Sau khi hoàn thành phiên bản đầu, em phân tích lỗi và thấy một điểm yếu: khi SBOM bị **xoá hẳn** một số thư viện, phiên bản đầu không tìm lại được — nó chỉ mở rộng từ những gì đã có. Vì vậy em làm **bản cải tiến** với hai ý.

*[chỉ dòng “Cách làm”]* Ý thứ nhất là **closure — tính đóng của đồ thị phụ thuộc**: nếu thư viện A có mặt, thì mọi thứ A yêu cầu cũng phải có mặt; em thêm các thư viện còn thiếu rồi lặp lại cho đến khi không còn gì để thêm. Ý thứ hai là **release-train**: các thư viện cùng họ — ví dụ `@babel/*` — thường được phát hành cùng version, nên khi đoán version, em ưu tiên *mềm* những version trùng với “anh em” của nó.

*[chỉ ba số lớn]* Kết quả trên SBOM **suy giảm nặng**: tỉ lệ lỗ hổng tìm lại tăng từ **0,60 lên 0,72**. F1 tăng từ 0,63 lên 0,65 trên tập test; từ 0,64 lên **0,70** trên 24 repo hold-out với p bằng 0,007; và từ 0,67 lên **0,71** khi có AI, trên 48 mẫu. Với 0,71, bản cải tiến vượt xa LLM hỏi thẳng là 0,49. Đáng chú ý là bản cải tiến **không cần AI** vẫn ngang bản đầu có AI, tức closure thay được khoảng 33 lần gọi AI mỗi SBOM.

*[chỉ dòng “Giới hạn”]* Nhưng em xin nói thẳng ba giới hạn. **Một**, trên SBOM lỗi tự nhiên, bản cải tiến **không đổi** — vẫn 0,60. **Hai**, mức tăng F1 **nhỏ**, và sau hiệu chỉnh Holm cho 9 phép so sánh thì **không còn ý nghĩa thống kê** — giá trị nhỏ nhất là p bằng 0,057. **Ba**, precision giảm từ 0,83 xuống 0,76, vì thư viện được tìm lại có version chưa chắc chắn nên sinh thêm báo động giả. Cái được chính của bản cải tiến là **độ đầy đủ**, không phải một bước nhảy về F1.

**[▶]**

---

## Slide 20 — Tự kiểm tra: đối chiếu công cụ chuẩn, ba ý tưởng không hiệu quả  *(≈ 100 giây)*

Phần này em muốn nói về độ tin cậy của chính phép đo của mình.

*[chỉ khối đối chiếu osv-scanner]* Bộ chấm lỗ hổng em dùng là do em tự viết. Để kiểm tra, em đối chiếu nó với **osv-scanner** — công cụ chính thức của Google — trên 30 SBOM. Lần đầu, chỉ **96,7%** phát hiện của em được osv-scanner xác nhận, riêng Maven chỉ 80%. Em đã tìm ra nguyên nhân: **một lỗi của em.** Khi một advisory liệt kê nhiều package, em áp dải version của *mọi* package trong advisory lên package đang xét. Ví dụ, `netty-codec-http 4.2.17` bị gán nhầm một lỗ hổng đã được vá từ bản 4.1.44, chỉ vì advisory đó còn liệt kê một package khác chưa có bản vá.

Em đã sửa lỗi, thêm unit test, và **chấm lại toàn bộ 2.277 lượt chạy** từ cache. Sau khi sửa: **1.052 trên 1.052** phát hiện khớp với osv-scanner. Hệ quả là con số tiêu đề đổi từ **0,17 → 0,63 thành 0,24 → 0,60**. Thứ hạng các phương pháp **không đổi**, và khoảng cách giữa VERA với chạy lại npm/uv thậm chí rõ hơn. *(Nếu được hỏi: osv-scanner còn thấy thêm 64 phát hiện, toàn bộ là advisory công bố sau ngày chụp OSV của em.)*

*[chỉ khối ba kết quả âm tính]* Bên phải là **ba ý tưởng em thử nhưng không hiệu quả**, và em vẫn báo cáo:
- **AI đề xuất version có kiểm chứng**: 95% đề xuất qua được verifier, nhưng **chỉ 47% là đúng**. Verifier loại được giá trị *bịa*, nhưng không thể biến một version *có thật* thành version *đúng*. Đó là lý do bản cải tiến không để AI đoán version.
- **Suy luận chung thời điểm lock cho cả SBOM**: giảm trên tập tinh chỉnh, tăng trên test, và trái chiều trên hold-out — nên em không bật mặc định.
- **Mô phỏng npm gộp bản sao**: không có tác động đo được.

Bài học: đối chiếu với một công cụ tham chiếu độc lập tìm ra lỗi mà kiểm tra nội bộ bỏ sót.

**[▶]**

---

## Slide 21 — Demo: công cụ VERA  *(≈ 20 giây nói + 4–5 phút demo)*

Sau đây em xin demo công cụ VERA. Em đã xây dựng một giao diện web bằng Streamlit, gồm năm bước như trên slide: chẩn đoán, khôi phục, lỗ hổng, đồ thị, và AI trace. Em sẽ dùng một mẫu thật: dự án npm `chrome-devtools-mcp`.

*[chuyển sang cửa sổ trình duyệt]*

> **Chuẩn bị trước giờ trình bày (làm 1 lần, mất ~1 phút):** chạy giao diện ở chế độ offline để không phụ thuộc mạng/LLM:
> `VERA_OFFLINE=1 .venv/bin/streamlit run app/streamlit_app.py`
> Mở sẵn, chọn mẫu và bấm “▶ Khôi phục SBOM” một lần để kiểm tra, sau đó quay lại trạng thái ban đầu.

### Kịch bản demo (số liệu thật của mẫu này)

**Mở đầu (thanh bên trái)**
> Ở thanh bên trái, em chọn nguồn SBOM là “Mẫu demo (dữ liệu thật)”, và chọn mẫu `chrome-devtools-mcp`, dạng lỗi “Lỗi tự nhiên”. Em bật LLM agent, và đặt ngân sách là 10 — tức số lần tối đa được gọi AI cho mỗi SBOM. Giờ em bấm **“▶ Khôi phục SBOM”**.

**Tab 1 — 🩺 Chẩn đoán** *(trước khi chạy cũng đã xem được)*
> Tab đầu tiên trả lời câu hỏi: SBOM này **đang thiếu gì?** SBOM chỉ có **30 thư viện**, và chỉ **23%** trong số đó quét được. *[chỉ vào dòng cảnh báo vàng “Lỗi cấp SBOM: SUSPECTED_MISSING_TRANSITIVE”]* VERA chẩn đoán đây là SBOM *nghi thiếu phụ thuộc gián tiếp* — đúng với vấn đề em nêu ở phần đầu.

**Tab 2 — 🔧 Khôi phục**
> Tab thứ hai cho biết VERA **đã sửa gì, và dựa trên bằng chứng nào.** *[chỉ vào số component]* Từ **30 thư viện, VERA khôi phục lên 490**; ground truth có 471. *[chỉ vào bảng, cột “phương pháp”]* Phần lớn — 460 thư viện — đến từ bước tìm lại phụ thuộc gián tiếp, mỗi dòng kèm bằng chứng. *[chọn một thư viện trong ô “Phân phối xác suất version”, ví dụ `@toon-format/toon`]* Với thư viện này, đây là **xác suất của từng version**: 4.4.0 có xác suất 0,71, 4.1.1 có 0,26 — đúng như mô hình thời gian em trình bày ở ý tưởng thứ nhất. Version có xác suất cao nhất được chọn, nhưng các khả năng khác vẫn được giữ lại.

**Tab 3 — 🐞 Lỗ hổng trước/sau**
> Tab thứ ba là phần quan trọng nhất. *[chỉ ba số]* SBOM lỗi: scanner thấy **0** lỗ hổng. Sau khôi phục: **1** lỗ hổng ở mức “chắc chắn”, kèm **47** lỗ hổng ở mức “có thể” cần xem xét. Vì đây là dữ liệu thật có đáp án, *[chỉ bảng so với ground truth]* em so sánh luôn: mẫu này chỉ có **2 lỗ hổng thật**; VERA tìm đúng **1**, không báo nhầm cái nào — precision 1,00, recall 0,50, **F1 từ 0 lên 0,67**. Em xin nói thẳng là VERA **bỏ sót 1** lỗ hổng. 47 dòng “có thể” không tính vào chỉ số: đó là danh sách người phân tích nên xem lại — cái giá của việc version còn bất định — thay vì để scanner im lặng.

**Tab 4 — 🕸️ Đồ thị phụ thuộc**
> Tab thứ tư hiển thị **đồ thị phụ thuộc.** *[chọn “Sau khôi phục”, tick “Chỉ đường dẫn tới lỗ hổng”]* Ta thấy đường đi từ dự án gốc, qua các phụ thuộc gián tiếp, đến thư viện có lỗ hổng. Các nút màu “tìm lại” chính là những thư viện VERA khôi phục — dự án không hề khai báo trực tiếp, nhưng vẫn bị ảnh hưởng.

**Tab 5 — 🤖 Agent trace**
> Tab cuối cùng là **nhật ký của AI.** Với mẫu lỗi tự nhiên này, tab **trống** — và đó là chủ ý của thiết kế: thuật toán đã giải quyết hết, nên không cần gọi AI. Để thấy AI hoạt động, em đổi dạng lỗi sang **“Suy giảm nặng”** rồi chạy lại. *[chọn “Suy giảm nặng”, bấm “▶ Khôi phục SBOM”]* Lần này SBOM đầu vào có 320 thư viện, VERA khôi phục lên 456; scanner từ **0** lỗ hổng lên **2 trên 2** lỗ hổng thật. Trong tab Agent trace có **10 task**; mỗi dòng là một lần AI được gọi — loại task, thư viện, số lần tra cứu, và **verifier chấp nhận ✅ hay bác ⛔**. *[mở dòng ⛔ “BUNDLE-NAME”]* Ở đây AI đề xuất một thư viện nhưng **thiếu tên**, nên verifier bác — lý do hiển thị ngay trên màn hình. Nhờ vậy toàn bộ quá trình đều **minh bạch và có thể kiểm tra lại**.

**(Tuỳ chọn, nếu được hỏi về input thật) — SBOM do Syft sinh ra**
> Để kiểm tra trên SBOM do công cụ thật sinh ra, em chọn mẫu `[Syft thật · maven] org.apache.parquet__parquet-hadoop__1.15.1`, cấu hình Syft “Mặc định”, rồi bấm **“▶ Khôi phục SBOM”**. Đây là output nguyên trạng của **Syft v1.18.1** khi quét `pom.xml` đã phát hành, đáp án là SBOM do chính dự án công bố. Syft chỉ thấy **24 thư viện**, scanner tìm được **7 lỗ hổng**. VERA tìm lại 192 thư viện gián tiếp, lên **102 lỗ hổng**; so với đáp án, F1 từ **0,14 lên 0,90**. Em xin nói rõ: đây là ca tốt nhất; trung bình trên 25 SBOM Maven do Syft sinh ra, mức cải thiện nhỏ hơn nhiều. Với mẫu `zookeeper 3.9.0`, cần tick **“Khai báo artifact gốc”**, vì Syft ghi timestamp là giờ chạy công cụ: không khai báo thì F1 giảm 0,31 → 0,20, có khai báo thì tăng lên 0,79.

**Kết demo**
> Đó là toàn bộ quy trình của công cụ VERA. Em xin quay lại phần slide.

> **Dự phòng:** (1) nếu giao diện chậm hoặc lỗi, chạy offline như trên và/hoặc dùng ảnh chụp màn hình đã chuẩn bị; (2) nếu hết giờ, chỉ demo mẫu tự nhiên qua tab 1–4 (≈ 3 phút) và nói một câu về tab 5.

**[▶]**

---

# PHẦN 4 — BÀI HỌC VÀ HƯỚNG TIẾP THEO

## Slide 22 — Phân đoạn Phần 4  *(≈ 10 giây)*

Phần cuối cùng, em xin trình bày những hạn chế, hướng phát triển và các bài học rút ra.

**[▶]**

---

## Slide 23 — Còn hạn chế — và hướng đi tiếp  *(≈ 70 giây)*

Em xin thẳng thắn chỉ ra bốn hạn chế của đề tài, và hướng giải quyết tương ứng.

*[chỉ từng dòng của bảng]*

**Một**, thư viện được **tìm lại** có version chưa chắc chắn, nên sinh thêm báo động giả — precision giảm từ 0,83 xuống 0,76. Hướng tiếp theo là **ước lượng version tốt hơn cho các thư viện được tìm lại.**

**Hai**, **tập tinh chỉnh chỉ có 34 SBOM** — quá nhỏ để chọn thành phần có tác động cỡ 0,03 điểm F1. Ví dụ, suy luận thời điểm lock bị loại trên tập tinh chỉnh nhưng lại tăng điểm trên test. Cần một **tập tinh chỉnh lớn hơn.**

**Ba**, **verifier bảo thủ**: nó từng bác nhầm đề xuất đúng — như image redis; và trong 109 đề xuất version bị bác, có 36 đề xuất thực ra là đúng. Hướng tiếp theo là cho verifier **chấm điểm theo xác suất** thay vì nhị phân.

**Bốn**, VERA mới chỉ trả lời câu hỏi “thư viện có lỗ hổng có mặt hay không”, chứ **chưa xét đoạn mã có lỗ hổng có thực sự được gọi đến** hay không. Hướng tiếp theo là **kết hợp với phân tích reachability** để giảm thêm báo động giả.

Ngoài ra, các thí nghiệm có AI có mẫu nhỏ — từ 18 đến 48 SBOM — do giới hạn chi phí; và bản cải tiến được thiết kế sau khi em xem lỗi trên tập test, nên em dùng tập hold-out để kiểm chứng độc lập.

**[▶]**

---

## Slide 24 — Ba điều rút ra  *(≈ 60 giây)*

Để kết lại, em xin tóm tắt **ba điều** rút ra từ đề tài.

*[chỉ số 1]* **Thứ nhất**, **SBOM lỗi che gần hết lỗ hổng.** Một báo cáo scanner “sạch” **không có nghĩa** là phần mềm an toàn — có thể đơn giản là scanner không nhìn thấy gì.

*[chỉ số 2]* **Thứ hai**, chỉ cần **hiểu đúng cách package manager chọn version**, ta đã giải quyết được phần lớn vấn đề: F1 tăng từ **0,24 lên 0,60**, mà không cần mã nguồn — và kết quả lặp lại trên 24 repo mới.

*[chỉ số 3]* **Thứ ba**, **AI thực sự hữu ích khi đứng sau thuật toán**, và khi **mọi câu trả lời của nó đều được kiểm chứng.** Giao cho AI việc *nhận diện*, không phải việc đoán version. Để AI tự làm một mình thì vừa kém hơn, vừa bịa dữ liệu.

*[chỉ dòng đóng góp]* Tổng kết lại, đề tài có bốn đóng góp: **bộ dữ liệu SBOM-RepairBench** với SBOM thật có đáp án; **phương pháp VERA**; **một đánh giá thực nghiệm** đầy đủ có kiểm định thống kê, kể cả các kết quả không thành công; và **một công cụ mã nguồn mở** mà mọi người có thể sử dụng.

**[▶]**

---

## Slide 25 — Xin cảm ơn  *(≈ 15 giây)*

Phần trình bày của em đến đây là hết. Toàn bộ mã nguồn, dữ liệu và kết quả đều được công khai tại địa chỉ GitHub trên màn hình.

Em xin chân thành cảm ơn thầy cô và các bạn đã lắng nghe. Em rất mong nhận được những câu hỏi và góp ý.

*(Dừng 2–3 giây trên slide này.)*

---

# PHỤ LỤC — chỉ dùng khi được hỏi

Mỗi phụ lục có một đoạn nói ngắn để dùng khi hội đồng hỏi đúng chủ đề.

## Slide 26 — Phụ lục A · Kết quả theo hệ sinh thái

> Đây là kết quả tách theo từng hệ sinh thái (Maven 25, npm 29, PyPI 24 SBOM). VERA đạt F1 **0,86 với Maven**, **0,41 với npm** và **0,54 với PyPI**. So với chạy lại npm/uv, lần lượt là 0,68 / 0,34 / 0,28; còn SBOM gốc là 0,48 / 0,10 / 0,17. VERA tốt hơn ở cả ba, đặc biệt là PyPI. npm là hệ sinh thái khó nhất, vì cây phụ thuộc rất sâu và rất nhiều phụ thuộc gián tiếp.

## Slide 27 — Phụ lục B · Kiểm định thống kê

> Đây là các kiểm định Wilcoxon cặp, đã hiệu chỉnh Holm cho nhiều phép so sánh trong từng nhóm câu hỏi. Các kết luận chính đều có ý nghĩa: VERA hơn chạy lại npm/uv (p = 0,003), VERA + AI hơn hỏi thẳng LLM và ReAct agent, và AI có ích trên container (p = 0,005). Hai dòng **không có ý nghĩa** em giữ nguyên trong bảng: AI so với thuật toán thuần trên SBOM suy giảm nặng (p Holm = 0,239), và so sánh với Opus trên SBOM suy giảm nặng. Với họ so sánh bản đầu và bản cải tiến (9 phép), từng phép riêng lẻ có p < 0,05 ở các kịch bản suy giảm nặng, nhưng sau Holm thì nhỏ nhất là 0,057 — chỉ so sánh bản cải tiến + AI với LLM hỏi thẳng còn ý nghĩa (p = 0,008). Em báo cáo trung thực những kết quả này.

## Slide 28 — Phụ lục C · Độ tin cậy của xác suất lỗ hổng

> Biểu đồ này kiểm tra xem xác suất VERA đưa ra có đáng tin không. Trục ngang là xác suất dự đoán, trục dọc là tỉ lệ thực sự đúng. Nếu các điểm nằm gần đường chéo, nghĩa là khi VERA nói 80% thì thực tế đúng khoảng 80%. Kết quả khá sát ở vùng giữa. Chỉ số Brier là **0,25** — càng thấp càng tốt; khi bỏ mô hình thời gian, con số này tăng lên 0,56. Hai điểm cần lưu ý: tầng “có thể” vẫn chứa **17–42%** lỗ hổng thật nên không được bỏ qua; và tầng “chắc chắn” đúng 83% — hơi quá tự tin, chủ yếu do thư viện gián tiếp được thêm nhầm version.

## Slide 29 — Phụ lục D · Micro-F1

> F1 chính em dùng là trung bình theo từng SBOM. Để kiểm tra kết quả không bị lệch bởi các SBOM nhỏ, em tính thêm micro-F1 — gộp toàn bộ **3.481 lỗ hổng thật** lại. Kết luận không đổi: VERA đạt **0,60** (precision 0,75, recall 0,50 — tìm đúng 1.728 lỗ hổng), so với **0,35** của chạy lại npm/uv (798 lỗ hổng). SBOM gốc có precision bằng 1 nhưng recall chỉ 0,02 — tức là thứ gì nó thấy thì đúng, nhưng gần như nó không thấy gì.

## Slide 30 — Tài liệu tham khảo

> (Không cần nói. Nếu được hỏi về các công trình liên quan: Zhou et al. 2025 chỉ ra giới hạn của quản lý lỗ hổng dựa trên SBOM; O’Donoghue et al. 2024 đo ảnh hưởng của công cụ sinh SBOM; Spracklen et al. 2025 về hiện tượng LLM bịa tên package; ReAct của Yao et al. 2023 là baseline agent.)

---

## Ghi chú khi trình bày

- **Tổng thời gian nói** (không tính demo, phụ lục) ≈ 21 phút. Nếu cần rút ngắn còn ~15 phút: lược đoạn “neo thời gian” ở slide 9, bỏ đoạn Maven POM/BOM ở slide 10, rút slide 18 còn 2 câu, rút slide 19 còn hai ý chính + giới hạn, và ở slide 20 chỉ nói khối osv-scanner rồi điểm tên ba kết quả âm tính.
- Mỗi slide nên dừng 1 giây sau khi bấm sang rồi mới nói, để người xem kịp nhìn tiêu đề.
- Thuật ngữ nên đọc: SBOM = “ét-bom”; F1 = “ép-một”; npm = “en-pi-em”; PyPI = “pai-pi-ai”; OSV = “ô-ét-vê”.
- Nếu bị hỏi “sao số lần này khác con số trước đây (0,17 → 0,63)?”: đó là số trước khi sửa lỗi bộ chấm; slide 20 giải thích đầy đủ.
