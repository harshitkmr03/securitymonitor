package com.harshit.securitymonitor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "security.demo.enabled=true"
})
@AutoConfigureMockMvc
class DemoModeIntegrationTests {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;

    @Test
    void demoModeSeedsDataAndAllowsOneClickAdminAndUserLogin() throws Exception {
        mockMvc.perform(get("/api/auth/demo/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true));

        MvcResult adminLogin = mockMvc.perform(post("/api/auth/demo/login")
                        .param("role", "ADMIN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("demo-admin"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andReturn();

        JsonNode json = objectMapper.readTree(adminLogin.getResponse().getContentAsString());
        String adminToken = json.get("token").asText();

        mockMvc.perform(get("/api/analytics/summary")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalLogins").isNumber())
                .andExpect(jsonPath("$.openThreats").isNumber())
                .andExpect(jsonPath("$.topOffendingIps").isArray());

        mockMvc.perform(post("/api/auth/demo/login")
                        .param("role", "USER"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("demo-user"))
                .andExpect(jsonPath("$.role").value("USER"));
    }
}
