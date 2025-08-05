package com.sashel.lambda_authorizer.config;

import com.google.auth.oauth2.GoogleCredentials;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.auth.FirebaseAuth;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;
import org.springframework.context.annotation.Profile;

import java.io.ByteArrayInputStream;
import javax.annotation.PostConstruct;
import java.nio.charset.StandardCharsets;
import java.io.InputStream;


@Slf4j
@Configuration
public class FirebaseConfig {

    private static final String LOCAL_ENV = "local";
    private static final String FIREBASE_SECRET_NAME = "firebase/serviceAccountKey"; // your AWS secret name

    @Bean
    public FirebaseAuth firebaseAuth() {
        return FirebaseAuth.getInstance();
    }

    // This method runs after bean creation
    @PostConstruct
    public void initFirebase(){
        try{
            // checking that if the lambda is working on aws or local
            if (FirebaseApp.getApps().isEmpty()) {
                InputStream serviceAccount = isRunningInLambda() ?
                        getSecretFromAWS(FIREBASE_SECRET_NAME) :
                        getLocalServiceAccount();



                // set firebase credentials using account key
                FirebaseOptions options = FirebaseOptions.builder()
                        .setCredentials(GoogleCredentials.fromStream(serviceAccount))
                        .build();


                // initialise firebase only if already not initialised
                if(FirebaseApp.getApps().isEmpty()){
                    FirebaseApp.initializeApp(options);
                    log.info("✅ Firebase initialized successfully");
                }
                else{
                    log.warn("⚠️ Firebase already initialized. Skipping re-init.");
                }
            }


        }
        catch (Exception e )
        {
            log.error("❌ Failed to initialize Firebase",e);
            throw new RuntimeException(" Firebase initialization failed",e);
        }
    }

    private boolean isRunningInLambda() {
        String awsEnv = System.getenv("AWS_LAMBDA_FUNCTION_NAME");
        return awsEnv != null && !awsEnv.isBlank();
    }

    private InputStream getLocalServiceAccount() {
        log.info("📦 Attempting to load Firebase credentials from local resource");
        InputStream stream = getClass().getClassLoader().getResourceAsStream("firebase-key.json");

        if (stream == null) {
            log.warn("⚠️ firebase-key.json not found in local classpath. Skipping Firebase init in local environment.");
            // Return dummy credentials to prevent crash — Firebase won't work but app won't break
            return new ByteArrayInputStream("{}".getBytes(StandardCharsets.UTF_8));
        }
        return stream;
    }


    private InputStream getSecretFromAWS(String secretName) {
        log.info("🔐 Fetching Firebase credentials from AWS Secrets Manager");

        SecretsManagerClient client = SecretsManagerClient.builder()
                .region(Region.of(System.getenv("AWS_REGION"))) // or hardcode temporarily
                .build();

        GetSecretValueRequest request = GetSecretValueRequest.builder()
                .secretId(secretName)
                .build();

        GetSecretValueResponse response = client.getSecretValue(request);
        return new ByteArrayInputStream(response.secretString().getBytes(StandardCharsets.UTF_8));
    }
}
