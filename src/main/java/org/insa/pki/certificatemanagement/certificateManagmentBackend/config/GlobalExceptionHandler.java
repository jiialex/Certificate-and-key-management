package org.insa.pki.certificatemanagement.certificateManagmentBackend.config;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Map<String, String> handleBadRequest(IllegalArgumentException ex) {
        System.err.println("⚠️  Validation error: " + ex.getMessage());
        return Map.of("message", ex.getMessage());
    }

    @ExceptionHandler(IllegalStateException.class)
    @ResponseStatus(HttpStatus.SERVICE_UNAVAILABLE)
    public Map<String, String> handleHsmUnavailable(IllegalStateException ex) {
        System.err.println("⚠️  HSM state error: " + ex.getMessage());
        return Map.of("message", ex.getMessage());
    }

    @ExceptionHandler(RuntimeException.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    public Map<String, String> handleRuntime(RuntimeException ex) {
        System.err.println("❌ Runtime error: " + ex.getMessage());
        return Map.of("message", ex.getMessage() != null ? ex.getMessage() : "Internal server error");
    }
}