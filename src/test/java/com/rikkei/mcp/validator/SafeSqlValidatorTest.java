package com.rikkei.mcp.validator;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SafeSqlValidatorTest {

    @Test
    @DisplayName("Test Case 1: Câu lệnh SELECT chưa có LIMIT -> Tự động nối LIMIT 100")
    void testCase1_NoLimit() {
        String input = "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'";
        String expected = "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Test Case 2: Câu lệnh SELECT có LIMIT <= 100 -> Giữ nguyên")
    void testCase2_LimitUnderOrEqual100() {
        String input = "select count(*) from deliveries limit 20";
        String expected = "select count(*) from deliveries limit 20";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Test Case 3: Câu lệnh SELECT có LIMIT > 100 -> Cưỡng chế ép về LIMIT 100")
    void testCase3_LimitOver100() {
        String input = "SELECT * FROM deliveries LIMIT 5000";
        String expected = "SELECT * FROM deliveries LIMIT 100";
        String actual = SafeSqlValidator.validateAndSanitize(input);
        assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Test Case 4 (Độc hại): Câu lệnh DDL DROP TABLE kèm dấu chấm phẩy -> Ném SecurityException")
    void testCase4_MaliciousDropTable() {
        String input = "DROP TABLE deliveries;";
        SecurityException exception = assertThrows(
            SecurityException.class,
            () -> SafeSqlValidator.validateAndSanitize(input)
        );
        assertTrue(
            exception.getMessage().contains("Chỉ cho phép thực thi câu lệnh SELECT") ||
            exception.getMessage().contains("Phát hiện từ khóa SQL nguy hiểm bị cấm")
        );
    }

    @Test
    @DisplayName("Test Case 5 (Lách luật): Câu lệnh SELECT chứa SQL Comment (--) -> Ném SecurityException")
    void testCase5_CommentBypass() {
        String input = "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries";
        SecurityException exception = assertThrows(
            SecurityException.class,
            () -> SafeSqlValidator.validateAndSanitize(input)
        );
        assertTrue(exception.getMessage().contains("Phát hiện từ khóa SQL nguy hiểm bị cấm: --"));
    }

    @Test
    @DisplayName("Test Bổ sung: Chặn câu lệnh UPDATE, DELETE, INSERT, TRUNCATE, ALTER, EXEC, GRANT, REVOKE")
    void testForbiddenKeywords() {
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("DELETE FROM deliveries"));
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("UPDATE deliveries SET status='DONE'"));
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("INSERT INTO deliveries VALUES(1)"));
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("TRUNCATE TABLE deliveries"));
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("ALTER TABLE deliveries ADD col VARCHAR(10)"));
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("SELECT * FROM deliveries; DROP TABLE users;"));
        assertThrows(SecurityException.class, () -> SafeSqlValidator.validateAndSanitize("SELECT * FROM deliveries /* dangerous comment */ WHERE 1=1"));
    }
}
