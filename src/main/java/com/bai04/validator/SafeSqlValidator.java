package com.bai04.validator;

/**
 * Wrapper / Delegate sang com.rikkei.mcp.validator.SafeSqlValidator
 */
public class SafeSqlValidator {
    public static String validateAndSanitize(String rawSql) {
        return com.rikkei.mcp.validator.SafeSqlValidator.validateAndSanitize(rawSql);
    }
}

