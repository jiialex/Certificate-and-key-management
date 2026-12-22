package org.insa.pki.certificatemanagement.certificateManagmentBackend.config;

import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.Role;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.model.UserEntity;
import org.insa.pki.certificatemanagement.certificateManagmentBackend.repository.UserRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class DataInitializer implements ApplicationRunner {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public DataInitializer(UserRepository userRepository,
                           PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (userRepository.findByUsername("admin").isEmpty()) {

            UserEntity admin = new UserEntity();
            admin.setUsername("admin");
            admin.setEmail("admin@nexuspki.com");
            admin.setPassword(passwordEncoder.encode("admin123"));
            admin.setRole(Role.ADMIN);
            admin.setEnabled(true);
            admin.setApproved(true);

            userRepository.save(admin);

            System.out.println("✅ Admin user created — username: admin / password: Admin@123");
        } else {
            System.out.println("ℹ️  Admin user already exists");
        }
    }
}