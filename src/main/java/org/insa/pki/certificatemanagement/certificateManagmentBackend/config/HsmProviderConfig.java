package org.insa.pki.certificatemanagement.certificateManagmentBackend.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.File;
import java.nio.file.Files;
import java.security.Provider;
import java.security.Security;

@Configuration
public class HsmProviderConfig {

    @Value("${softhsm.pkcs11.library}")
    private String libraryPath;

    @Value("${softhsm.slot-list-index:0}")
    private String slotListIndex;

    @Bean
    public Provider softHsmProvider() throws Exception {

        Provider existing = Security.getProvider("SunPKCS11-SoftHSM");

        if (existing != null) {
            System.out.println("SoftHSM provider already registered.");
            return existing;
        }

        if (!new File(libraryPath).exists()) {
            throw new IllegalStateException(
                    "SoftHSM library not found: " + libraryPath
            );
        }

        String configContent =
                "name = SoftHSM\n" +
                "library = " + libraryPath + "\n" +
                "slotListIndex = " + slotListIndex + "\n";

        File tempConfig = File.createTempFile("pkcs11", ".cfg");

        Files.writeString(tempConfig.toPath(), configContent);

        Provider base = Security.getProvider("SunPKCS11");

        if (base == null) {
            throw new IllegalStateException(
                    "SunPKCS11 provider is unavailable."
            );
        }

        Provider provider = base.configure(tempConfig.getAbsolutePath());

        Security.addProvider(provider);

        System.out.println(
                "SoftHSM provider registered: " + provider.getName()
        );

        return provider;
    }
}
