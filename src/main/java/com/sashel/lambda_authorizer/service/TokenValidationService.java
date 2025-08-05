package com.sashel.lambda_authorizer.service;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseAuthException;
import com.google.firebase.auth.FirebaseToken;
import com.google.firebase.auth.UserRecord;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/*
    This service responsible for the token validation and
    extracting the uid , email, phone and custom roles
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TokenValidationService {

    private final FirebaseAuth firebaseAuth;

     public FirebaseToken validateToken(String token ){
         try{
           // verifying the firebase token
            FirebaseToken decodedToken = firebaseAuth.verifyIdToken(token);
             log.info(" firebase Token validated ");
             return decodedToken;
         }
         catch (Exception e)
         {
             log.error("token verification failed: {} " , e.getMessage());
             throw new TokenValidationException("invalid or expired token", e);
         }

     }

     // extracting the uid from firebase token
     public String extractUid(FirebaseToken firebaseToken){
         String uid = firebaseToken.getUid();
         log.debug("extracted uid : {}" , uid);
         return uid;
     }

     // extracting email from the token
    public String extractEmail(FirebaseToken firebaseToken){

        String email = firebaseToken.getEmail();
        log.debug("extracted email : {} ",email);
        return email !=null ? email : "NOT_PROVIDED";
    }

    // extracting role from token claims
    public String extractRole(FirebaseToken firebaseToken){
        Object roleClaim = firebaseToken.getClaims().get("role");
        String role = roleClaim != null ? roleClaim.toString(): "buyer";
        log.debug("extracted role : {}",role);
        return role;
    }

    // extracting phone form token
    public String extractPhone(FirebaseToken firebaseToken){
         try{
             UserRecord userRecord = firebaseAuth.getUser(firebaseToken.getUid());
             String phone = userRecord.getPhoneNumber();
             log.debug("extracted Phone : {}",phone);
             return phone !=null ? phone : "NOT_PROVIDED";
         } catch (FirebaseAuthException e) {
             throw new RuntimeException(e);

         }

    }

    // custom exception handler for handling exceptions
     static class TokenValidationException extends RuntimeException
     {
         public TokenValidationException(String message , Throwable cause ){
             super(message, cause);
         }
     }
}
