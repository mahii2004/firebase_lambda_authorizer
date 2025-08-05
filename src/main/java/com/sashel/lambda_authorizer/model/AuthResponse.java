package com.sashel.lambda_authorizer.model;


import lombok.Data;

import java.util.List;
import java.util.Map;

// this response will send to gateway after verification of token
@Data
public class AuthResponse {
    private String principleId;
    private PolicyDocument policyDocument;

    private Map<String,String> context;

    @Data
    public static class PolicyDocument{
        private String Version;
        private List<Statement> Statement;

        @Data
        public static class Statement{
            private String Action;
            private String Effect;
            private String Resource;
        }
    }
}
