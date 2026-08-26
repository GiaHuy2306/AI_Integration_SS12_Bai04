package com.rikkei.mcp.validator;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lớp phòng vệ bảo mật SQL và chống tràn Token cho execute_sql_query Tool.
 * 
 * Đảm bảo 3 quy tắc an toàn nghiêm ngặt:
 * - Quy tắc 1: Chỉ cho phép câu lệnh bắt đầu bằng SELECT.
 * - Quy tắc 2: Chặn đứng các từ khóa DDL/DML nguy hiểm (DROP, DELETE, UPDATE, INSERT, ALTER, TRUNCATE, GRANT, REVOKE, EXEC),
 *               ký tự comment SQL (--, /*, *\/) và dấu chấm phẩy (;).
 * - Quy tắc 3: Tự động cưỡng chế mệnh đề LIMIT 100 để chống tràn bộ nhớ JVM và Context Window của LLM.
 */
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

    /**
     * Kiểm duyệt và chuẩn hóa câu lệnh SQL trước khi thực thi.
     * 
     * @param rawSql Câu lệnh SQL thô do AI sinh ra
     * @return Câu lệnh SQL đã được làm sạch và cưỡng chế LIMIT an toàn
     * @throws SecurityException nếu câu lệnh vi phạm bất kỳ quy tắc an toàn nào
     */
    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Câu lệnh SQL không được để trống.");
        }

        String sql = rawSql.trim();

        // =========================================================================
        // QUY TẮC 1: Chỉ chấp nhận câu lệnh SELECT
        // =========================================================================
        if (!SELECT_PREFIX_PATTERN.matcher(sql).find()) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // =========================================================================
        // QUY TẮC 2: Lọc ký tự nguy hiểm (; , -- , /* , */) & từ khóa phá hoại
        // =========================================================================
        // 2.1. Kiểm tra dấu chấm phẩy phân tách đa lệnh (Stacked Queries Injection)
        if (sql.contains(";")) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: ;");
        }

        // 2.2. Kiểm tra các ký tự comment SQL nguy hiểm
        if (sql.contains("--")) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: --");
        }
        if (sql.contains("/*") || sql.contains("*/")) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: /* hoặc */");
        }

        // 2.3. Kiểm tra các từ khóa cấm phá hoại dữ liệu
        Matcher keywordMatcher = FORBIDDEN_KEYWORDS_PATTERN.matcher(sql);
        if (keywordMatcher.find()) {
            String forbiddenKeyword = keywordMatcher.group(1);
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + forbiddenKeyword.toUpperCase());
        }

        // =========================================================================
        // QUY TẮC 3: Tự động cưỡng chế LIMIT 100
        // =========================================================================
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sql);
        if (limitMatcher.find()) {
            // Đã có mệnh đề LIMIT: kiểm tra giá trị N
            String limitValueStr = limitMatcher.group(1);
            try {
                long limitValue = Long.parseLong(limitValueStr);
                if (limitValue > MAX_LIMIT) {
                    // Nếu N > 100, thay thế thành LIMIT 100
                    sql = limitMatcher.replaceFirst("LIMIT " + MAX_LIMIT);
                }
                // Nếu N <= 100, giữ nguyên câu lệnh
            } catch (NumberFormatException e) {
                // Trường hợp số quá lớn tràn kiểu long -> ép về 100
                sql = limitMatcher.replaceFirst("LIMIT " + MAX_LIMIT);
            }
        } else {
            // Chưa có LIMIT: tự động nối thêm LIMIT 100 vào cuối câu lệnh
            sql = sql + " LIMIT " + MAX_LIMIT;
        }

        return sql;
    }
}
