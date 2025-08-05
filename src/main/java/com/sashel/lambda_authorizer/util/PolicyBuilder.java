package com.sashel.lambda_authorizer.util;

import com.sashel.lambda_authorizer.model.AuthResponse;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Map;

@Slf4j
public class PolicyBuilder {

    // build Allow policy
    public static AuthResponse allow(String principleId, String resource , Map<String,String> context){
        log.info("Building Allow policy for principle ");
        return buildPolicy("Allow", principleId,resource,context);
    }

    // build deny policy
    public static AuthResponse deny(String principleId,String resource){
       log.warn("building Deny policy for Principle");
        return buildPolicy("Deny",principleId,resource,null);
    }

    public static AuthResponse buildPolicy(String effect,String principleId,String resource,Map<String,String> context){
        AuthResponse.PolicyDocument.Statement statement = new AuthResponse.PolicyDocument.Statement();
        statement.setAction("execute-api:Invoke");
        statement.setEffect(effect);
        statement.setResource(resource);

        AuthResponse.PolicyDocument policyDocument = new AuthResponse.PolicyDocument();
        // setting the version which aws used for IAM policies (fixed version identifier)
        policyDocument.setVersion("2012-10-17");
        policyDocument.setStatement(List.of(statement));

        AuthResponse response = new AuthResponse();
        response.setPrincipleId(principleId);
        response.setPolicyDocument(policyDocument);
        response.setContext(context);

        return response;
    }
}
