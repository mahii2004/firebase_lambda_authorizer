package com.sashel.lambda_authorizer.Function;

import com.google.firebase.auth.FirebaseToken;
import com.sashel.lambda_authorizer.config.PermissionLoader;
import com.sashel.lambda_authorizer.model.AuthResponse;
import com.sashel.lambda_authorizer.service.TokenValidationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.extension.ExtendWith;

@ExtendWith(MockitoExtension.class)
class TokenAuthorizerFunctionTest {

    @Mock
    private TokenValidationService tokenValidationService;

    @Mock
    private PermissionLoader permissionLoader;

    @Mock
    private FirebaseToken firebaseToken;

    @InjectMocks
    private TokenAuthorizerFunction tokenAuthorizerFunction;

    private Map<String, Object> input;

    @BeforeEach
    void init() {
        input = Map.of(
                "headers", Map.of("Authorization", "Bearer valid-token"),
                "methodArn", "arn:aws:execute-api:us-east-1:123456789012:api-id/stage/GET/resource"
        );
    }

    @Test
    void testApply_validTokenAndAuthorized() {
        // Mocks
        when(tokenValidationService.validateToken("valid-token")).thenReturn(firebaseToken);
        when(tokenValidationService.extractUid(firebaseToken)).thenReturn("uid123");
        when(tokenValidationService.extractEmail(firebaseToken)).thenReturn("user@example.com");
        when(tokenValidationService.extractPhone(firebaseToken)).thenReturn("1234567890");
        when(tokenValidationService.extractRole(firebaseToken)).thenReturn("ADMIN");

        when(permissionLoader.getPermissionsPerRole("ADMIN"))
                .thenReturn(List.of("arn:aws:execute-api:.*:.*:.*\\/GET\\/resource"));

        // Call
        AuthResponse response = tokenAuthorizerFunction.apply(input);

        // Assert
        assertEquals("Allow", response.getPolicyDocument().getStatement().get(0).getEffect());
        assertEquals("uid123", response.getPrincipleId());
        assertEquals("user@example.com", response.getContext().get("email"));
    }

    @Test
    void testApply_missingAuthHeader() {
        Map<String, Object> badInput = Map.of("headers", Map.of());

        AuthResponse response = tokenAuthorizerFunction.apply(badInput);

        assertEquals("Deny", response.getPolicyDocument().getStatement().get(0).getEffect());
        assertEquals("*", response.getPolicyDocument().getStatement().get(0).getResource());
    }

    @Test
    void testApply_unauthorizedRole() {
        when(tokenValidationService.validateToken("valid-token")).thenReturn(firebaseToken);
        when(tokenValidationService.extractUid(firebaseToken)).thenReturn("uid123");
        when(tokenValidationService.extractEmail(firebaseToken)).thenReturn("user@example.com");
        when(tokenValidationService.extractPhone(firebaseToken)).thenReturn("1234567890");
        when(tokenValidationService.extractRole(firebaseToken)).thenReturn("BUYER");

        // Doesn't match ARN
        when(permissionLoader.getPermissionsPerRole("BUYER"))
                .thenReturn(List.of("arn:aws:execute-api:.*:.*:.*\\/POST\\/resource"));

        AuthResponse response = tokenAuthorizerFunction.apply(input);

        assertEquals("Deny", response.getPolicyDocument().getStatement().get(0).getEffect());
        assertEquals("uid123", response.getPrincipleId());
    }

    @Test
    void testApply_tokenValidationFails() {
        when(tokenValidationService.validateToken("valid-token"))
                .thenThrow(new RuntimeException("invalid token"));

        AuthResponse response = tokenAuthorizerFunction.apply(input);

        assertEquals("Deny", response.getPolicyDocument().getStatement().get(0).getEffect());
        assertEquals("*", response.getPolicyDocument().getStatement().get(0).getResource());
    }
}
