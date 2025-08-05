package com.sashel.lambda_authorizer.service;


import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseToken;
import com.google.firebase.auth.UserRecord;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
public class TokenVerificationServiceTest {

    @Mock
    private FirebaseAuth firebaseAuth;

    @Mock
    private FirebaseToken mockToken;
    @Mock
    private UserRecord mockUserRecord;

    @InjectMocks
    private TokenValidationService tokenValidationService;


    @Test
    void testValidateToken_shouldReturnTokenOnValid () throws Exception {
       String token = "valid_Token";
        // Static FirebaseAuth call workaround: assume FirebaseAuth.getInstance().verifyIdToken(token) works
       when(firebaseAuth.verifyIdToken(token)).thenReturn(mockToken);

       FirebaseToken result = tokenValidationService.validateToken(token);

       assertNotNull(result);
       assertEquals(mockToken,result);
       verify(firebaseAuth).verifyIdToken(token);
    }

    @Test
    void testValidateToken_shouldThrowExceptionOnInvalid() throws Exception{
        String token = "Invalid_token";
        when(firebaseAuth.verifyIdToken(token)).thenThrow(new RuntimeException("Invalid_Token"));

        RuntimeException exception = assertThrows(RuntimeException.class,() ->{
            tokenValidationService.validateToken(token);
        });
        assertTrue(exception.getMessage().contains("invalid or expired token"));
    }
    @Test
   void extractUid_shouldReturnUid(){
        when(mockToken.getUid()).thenReturn("test_uid");
        String uid = tokenValidationService.extractUid(mockToken);
        assertEquals("test_uid",uid);
   }

    @Test
    void extractEmail_shouldReturnEmail(){
        when(mockToken.getEmail()).thenReturn("user@example.com");
        String email = tokenValidationService.extractEmail(mockToken);
        assertEquals("user@example.com",email);
    }

    @Test
    void extractEmail_shouldReturnDefaultNull(){
        when(mockToken.getEmail()).thenReturn(null);
        String email = tokenValidationService.extractEmail(mockToken);
        assertEquals("NOT_PROVIDED",email);
    }

    @Test
    void extractRole_shouldReturnRole(){
        when(mockToken.getClaims()).thenReturn(Map.of("role","SELLER"));
        String role= tokenValidationService.extractRole(mockToken);
        assertEquals("SELLER",role);
    }

    @Test
    void extractRole_shouldReturnBuyerDefault(){
        when(mockToken.getClaims()).thenReturn(Map.of());
        String role = tokenValidationService.extractRole(mockToken);
        assertEquals("buyer",role);
    }

    @Test
    void extractPhone_shouldReturnPhone() throws Exception{
        when(mockToken.getUid()).thenReturn("uid_123");
        when(firebaseAuth.getUser("uid_123")).thenReturn(mockUserRecord);
        when(mockUserRecord.getPhoneNumber()).thenReturn("+911234567890");
        String phone = tokenValidationService.extractPhone(mockToken);
        assertEquals("+911234567890",phone);
    }



    @Test
    void extractPhone_shouldReturnNull() throws Exception{
        when(mockToken.getUid()).thenReturn("uid_123");
        when(firebaseAuth.getUser("uid_123")).thenReturn(mockUserRecord);
        when(mockUserRecord.getPhoneNumber()).thenReturn(null);
        String phone = tokenValidationService.extractPhone(mockToken);
        assertEquals("NOT_PROVIDED",phone);
    }


}
