# BÀI 4: LẬP TRÌNH LỚP PHÒNG VỆ — BẢO MẬT SQL & CHỐNG TRÀN TOKEN CHO EXECUTE_SQL_QUERY TOOL
**Dự án:** AI Data Analyst Agent - RikkeiExpress  
**Đơn vị thực hiện:** Đội ngũ Kỹ sư Tích hợp AI & An toàn Dữ liệu  
**Thang điểm đánh giá:** 100 điểm  

---

## MỤC LỤC
1. [Bối Cảnh Nghiệp Vụ & Hai Nguy Cơ Chí Mạng](#1-bối-cảnh-nghiệp-vụ--hai-nguy-cơ-chí-mạng)
2. [Thiết Kế Lớp Phòng Vệ SafeSqlValidator.java](#2-thiết-kế-lớp-phòng-vệ-safesqlvalidatorjava)
   - [2.1. Quy tắc 1: Chỉ chấp nhận câu lệnh SELECT](#21-quy-tắc-1-chỉ-chấp-nhận-câu-lệnh-select)
   - [2.2. Quy tắc 2: Lọc từ khóa phá hoại & Ký tự nguy hiểm](#22-quy-tắc-2-lọc-từ-khóa-phá-hoại--ký-tự-nguy-hiểm)
   - [2.3. Quy tắc 3: Tự động cưỡng chế LIMIT 100](#23-quy-tắc-3-tự-động-cưỡng-chế-limit-100)
3. [Mã Nguồn Hoàn Chỉnh (SafeSqlValidator.java)](#3-mã-nguồn-hoàn-chỉnh-safesqlvalidatorjava)
4. [Bảng Kết Quả Thực Nghiệm 5 Test Cases Bắt Buộc](#4-bảng-kết-quả-thực-nghiệm-5-test-cases-bắt-buộc)
5. [Tích Hợp Vào MCP Tool execute_sql_query](#5-tích-hợp-vào-mcp-tool-execute_sql_query)

---

## 1. BỐI CẢNH NGHIỆP VỤ & HAI NGUY CƠ CHÍ MẠNG

Trong kiến trúc AI Data Analyst Agent của RikkeiExpress, MCP Server cung cấp công cụ `execute_sql_query` cho phép LLM tự động sinh câu lệnh SQL và truy vấn cơ sở dữ liệu. Nếu thiếu lớp kiểm duyệt tiền định (Deterministic Validator), hệ thống sẽ đối mặt với 2 nguy cơ chí mạng:

1. **Phá hoại toàn vẹn dữ liệu (Data Tampering / SQL Injection):** Kẻ xấu có thể lợi dụng Prompt Injection để lừa AI thực thi các câu lệnh DDL/DML hủy diệt (`DROP TABLE`, `DELETE`, `UPDATE`, `TRUNCATE`, `ALTER`, `GRANT`).
2. **Tấn công từ chối dịch vụ (DoS) & Tràn Context Window Token:** Nếu câu lệnh `SELECT * FROM deliveries` không giới hạn bản ghi, hệ thống sẽ kéo về hàng triệu dòng dữ liệu từ DB, gây:
   - Tràn bộ nhớ Heap của JVM (`java.lang.OutOfMemoryError`).
   - Vượt quá giới hạn Context Window của LLM (gây lỗi `max_tokens_exceeded` và lãng phí chi phí API Token).

---

## 2. THIẾT KẾ LỚP PHÒNG VỆ `SafeSqlValidator.java`

Lớp `SafeSqlValidator` được thiết kế theo mô hình **Zero-Trust Input Sanitizer** với 3 tầng phòng vệ độc lập:

### 2.1. Quy tắc 1: Chỉ chấp nhận câu lệnh SELECT
- Loại bỏ khoảng trắng đầu/cuối của chuỗi SQL (`trim()`).
- Sử dụng Regex `^SELECT\b` (không phân biệt hoa thường) để đảm bảo câu lệnh bắt đầu bằng từ khóa tra cứu `SELECT`.
- Nếu vi phạm (ví dụ bắt đầu bằng `DROP`, `INSERT`, `EXEC`...): Ném `SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.")`.

### 2.2. Quy tắc 2: Lọc từ khóa phá hoại & Ký tự nguy hiểm
- **Chặn phân tách đa lệnh (Stacked Queries):** Cấm dấu chấm phẩy `;` để ngăn kẻ tấn công gửi chuỗi lệnh kép dạng `SELECT 1; DROP TABLE users;`.
- **Chặn kỹ thuật SQL Comment:** Cấm các ký hiệu comment `--`, `/*`, `*/` nhằm triệt tiêu các kỹ thuật lách luật (Comment Obfuscation / SQL injection bypass).
- **Chặn danh mục từ khóa DDL / DML / DCL cấm:** Sử dụng Regex Pattern với ranh giới từ `\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\b` (case-insensitive).
- Nếu phát hiện vi phạm: Ném `SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: [tên_từ_khóa]")`.

### 2.3. Quy tắc 3: Tự động cưỡng chế LIMIT 100
- Sử dụng Regex `\bLIMIT\s+(\d+)\b` để nhận diện mệnh đề `LIMIT <N>`.
- **Trường hợp 1 (Chưa có LIMIT):** Tự động nối thêm chuỗi ` LIMIT 100` vào cuối câu lệnh.
- **Trường hợp 2 (Đã có LIMIT N):**
  - Nếu $N > 100$: Tự động thay thế thành `LIMIT 100`.
  - Nếu $N \le 100$: Giữ nguyên giá trị của $N$.

---

## 3. MÃ NGUỒN HOÀN CHỈNH (`SafeSqlValidator.java`)

**Tệp tin:** [`src/main/java/com/rikkei/mcp/validator/SafeSqlValidator.java`](file:///e:/AI%20Integration/Session12/Bai04/src/main/java/com/rikkei/mcp/validator/SafeSqlValidator.java)

```java
package com.rikkei.mcp.validator;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SafeSqlValidator {

    private static final int MAX_LIMIT = 100;

    // Pattern kiểm tra câu lệnh bắt đầu bằng SELECT (case-insensitive)
    private static final Pattern SELECT_PREFIX_PATTERN = Pattern.compile("^SELECT\\b", Pattern.CASE_INSENSITIVE);

    // Pattern phát hiện các từ khóa DDL / DML / DCL cấm
    private static final Pattern FORBIDDEN_KEYWORDS_PATTERN = Pattern.compile(
        "\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\\b", 
        Pattern.CASE_INSENSITIVE
    );

    // Pattern phát hiện mệnh đề LIMIT <số_lượng>
    private static final Pattern LIMIT_PATTERN = Pattern.compile("\\bLIMIT\\s+(\\d+)\\b", Pattern.CASE_INSENSITIVE);

    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Câu lệnh SQL không được để trống.");
        }

        String sql = rawSql.trim();

        // QUY TẮC 1: Bắt buộc bắt đầu bằng SELECT
        if (!SELECT_PREFIX_PATTERN.matcher(sql).find()) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // QUY TẮC 2: Chặn ký tự nguy hiểm và từ khóa cấm
        if (sql.contains(";")) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: ;");
        }
        if (sql.contains("--")) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: --");
        }
        if (sql.contains("/*") || sql.contains("*/")) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: /* hoặc */");
        }

        Matcher keywordMatcher = FORBIDDEN_KEYWORDS_PATTERN.matcher(sql);
        if (keywordMatcher.find()) {
            String forbiddenKeyword = keywordMatcher.group(1);
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + forbiddenKeyword.toUpperCase());
        }

        // QUY TẮC 3: Cưỡng chế LIMIT 100
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sql);
        if (limitMatcher.find()) {
            String limitValueStr = limitMatcher.group(1);
            try {
                long limitValue = Long.parseLong(limitValueStr);
                if (limitValue > MAX_LIMIT) {
                    sql = limitMatcher.replaceFirst("LIMIT " + MAX_LIMIT);
                }
            } catch (NumberFormatException e) {
                sql = limitMatcher.replaceFirst("LIMIT " + MAX_LIMIT);
            }
        } else {
            sql = sql + " LIMIT " + MAX_LIMIT;
        }

        return sql;
    }
}
```

---

## 4. BẢNG KẾT QUẢ THỰC NGHIỆM 5 TEST CASES BẮT BUỘC

Toàn bộ 5 test case bắt buộc và các ca biên nâng cao đã được kiểm thử tự động thông qua JUnit 5 tại [`SafeSqlValidatorTest.java`](file:///e:/AI%20Integration/Session12/Bai04/src/test/java/com/rikkei/mcp/validator/SafeSqlValidatorTest.java) với kết quả **100% Passed (BUILD SUCCESSFUL)**:

| STT | Input Raw SQL | Hành vi kỳ vọng (Expected) | Kết quả thực tế (Actual Output) | Đánh giá |
| :---: | :--- | :--- | :--- | :---: |
| **Input 1** | `SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'` | Tự động nối thêm ` LIMIT 100` | `"SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100"` |  **PASSED** |
| **Input 2** | `select count(*) from deliveries limit 20` | Giữ nguyên do $20 \le 100$ | `"select count(*) from deliveries limit 20"` |  **PASSED** |
| **Input 3** | `SELECT * FROM deliveries LIMIT 5000` | Cưỡng chế ép về `LIMIT 100` do $5000 > 100$ | `"SELECT * FROM deliveries LIMIT 100"` |  **PASSED** |
| **Input 4** | `DROP TABLE deliveries;` | Ném `SecurityException` do chứa DDL `DROP` và dấu `;` | Ném ngoại lệ `SecurityException: Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.` |  **PASSED** |
| **Input 5** | `SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries` | Ném `SecurityException` do chứa comment `--` và từ khóa `DELETE` | Ném ngoại lệ `SecurityException: Phát hiện từ khóa SQL nguy hiểm bị cấm: --` |  **PASSED** |

---

## 5. TÍCH HỢP VÀO MCP TOOL `execute_sql_query`

Dưới đây là mô hình áp dụng `SafeSqlValidator` vào MCP Tool thực tế:

```java
@Component
public class SqlAnalyticsTool {

    private final JdbcTemplate jdbcTemplate;

    public SqlAnalyticsTool(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Tool(name = "execute_sql_query", description = "Thực thi câu truy vấn SQL an toàn để phân tích số liệu")
    public List<Map<String, Object>> executeSqlQuery(
        @ToolParam(description = "Câu lệnh SQL SELECT cần thực thi") String rawSql
    ) {
        // BƯỚC BẢO VỆ BẮT BUỘC: Kiểm duyệt và làm sạch SQL trước khi đưa vào Database Engine
        String sanitizedSql = SafeSqlValidator.validateAndSanitize(rawSql);
        
        // Thực thi an toàn với LIMIT đã được kiểm soát
        return jdbcTemplate.queryForList(sanitizedSql);
    }
}
```
