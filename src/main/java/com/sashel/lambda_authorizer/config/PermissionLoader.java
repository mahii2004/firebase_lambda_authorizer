package com.sashel.lambda_authorizer.config;

import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.reactivestreams.Publisher;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;

@Data
@Component
@RequiredArgsConstructor
public class PermissionLoader {

    @Value("#{'${permissions.SELLER}'.split(',')}")
    private List<String> sellerPermissions;
    @Value("#{'${permissions.ADMIN}'.split(',')}")
    private List<String> adminPermissions;
    @Value("#{'${permissions.BUYER}'.split(',')}")
    private List<String> buyerPermissions;

    public List<String> getPermissionsPerRole(String role){

        return switch (role.toUpperCase()){
            case "ADMIN" -> adminPermissions;
            case "SELLER" -> sellerPermissions;
            case "BUYER" -> buyerPermissions;
            default -> List.of();
        };
    }


}
