package com.sashel.lambda_authorizer.Function;

import com.google.firebase.auth.FirebaseToken;
import com.sashel.lambda_authorizer.config.PermissionLoader;
import com.sashel.lambda_authorizer.model.AuthResponse;
import com.sashel.lambda_authorizer.service.TokenValidationService;
import com.sashel.lambda_authorizer.util.PolicyBuilder;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

@Slf4j
@Component("tokenAuthorizerFunction")
@RequiredArgsConstructor
public class TokenAuthorizerFunction implements Function<Map<String,Object>, AuthResponse> {

    private final TokenValidationService tokenValidationService;
    private final PermissionLoader permissionLoader;

    // here lambda is triggered
    public AuthResponse apply(Map<String,Object> input){
        log.info("lambda authorizer triggered");
        try{
            // extracting the header from the request
            Map<String,String> headers = (Map<String,String>) input.get("headers");
            String authHeader = headers != null ? headers.get("Authorization") : "null";
            log.debug("authorization header :{}",authHeader);

            // validating header format
            if (authHeader == null || !authHeader.startsWith("Bearer ")){
                log.warn("Authorization header missing or invalid");
                return PolicyBuilder.deny("unknown", "*");
            }

            // removing bearer word to get the token
            String token = authHeader.substring(7);

            // token validation
            FirebaseToken firebaseToken = tokenValidationService.validateToken(token);

            // Getting values from token
            String uid = tokenValidationService.extractUid(firebaseToken);
            String email = tokenValidationService.extractEmail(firebaseToken);
            String phone = tokenValidationService.extractPhone(firebaseToken);
            String role = tokenValidationService.extractRole(firebaseToken);



            // getting methodArn from aws
            String methodArn = (String) input.get("methodArn");

           // log.info("Token verified . UID: {}, Email: {},role: {}, phone : {} ,methodArn : {}",uid,email,role,phone,methodArn);


            List<String> allowedArnPatterns = permissionLoader.getPermissionsPerRole(role);

           log.info("allowed ARN patterns : {}",allowedArnPatterns);

            // mathing the regular expressions with methodArn
            boolean matched = allowedArnPatterns.stream()
                                 .anyMatch(regex -> Pattern.matches(regex, methodArn));

            if(!matched){
                log.warn("Access denied for role {} on mehtodArn {}",role,methodArn );
                return PolicyBuilder.deny(uid,methodArn);
            }

            // return the IAM (Identify and access management) policy allow
            return PolicyBuilder.allow(uid,methodArn,Map.of(
               "uid",uid,
                "role",role,
                "email",email,
                "phone",phone
            ));



        } catch (Exception e) {
            log.error("Authorization failed : {}",e.getMessage(),e);
            // return the IAM policy deny
          return PolicyBuilder.deny("unknown", "*");
        }
    }

}
