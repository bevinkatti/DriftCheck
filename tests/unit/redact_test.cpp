#include "driftcheck/core/redact.hpp"

#include <gtest/gtest.h>
#include <string>

namespace {

TEST(RedactTest, PreservesNormalNonSecretText) {
  const std::string safe = "CMakeLists.txt at /workspace/caf\xC3\xA9/project --format json "
                           "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}";
  EXPECT_FALSE(dc::redact::contains_potential_secret(safe));
  EXPECT_EQ(dc::redact::redact_text(safe), safe);
}

TEST(RedactTest, RedactsApiTokensAndBearerHeaders) {
  const std::string gh_tok = std::string("ghp_") + "AbCdEf1234567890GhIjKl";
  const std::string aws_key = std::string("AKIA") + "IOSFODNN7EXAMPLE1";
  const std::string sk_key = std::string("sk-") + "proj1234567890abcdef1234";
  const std::string bearer_val = "eyJhbGciOiJIUzI1NiJ9.payload.sig123";

  const std::string input = "github=" + gh_tok + " aws=" + aws_key + " openai=" + sk_key +
                            "\nAuthorization: Bearer " + bearer_val + "\n";
  const std::string redacted = dc::redact::redact_text(input);

  EXPECT_EQ(redacted.find(gh_tok), std::string::npos);
  EXPECT_EQ(redacted.find(aws_key), std::string::npos);
  EXPECT_EQ(redacted.find(sk_key), std::string::npos);
  EXPECT_EQ(redacted.find(bearer_val), std::string::npos);
  EXPECT_NE(redacted.find("[REDACTED:GITHUB_TOKEN]"), std::string::npos);
  EXPECT_NE(redacted.find("[REDACTED:AWS_KEY]"), std::string::npos);
  EXPECT_NE(redacted.find("[REDACTED:API_KEY]"), std::string::npos);
  EXPECT_NE(redacted.find("Bearer [REDACTED]"), std::string::npos);
}

TEST(RedactTest, RedactsPrivateKeyBlocks) {
  const std::string pem = std::string("-----BEGIN ") +
                          "OPENSSH PRIVATE KEY-----\n"
                          "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
                          "-----END OPENSSH PRIVATE KEY-----\n";
  const std::string input = "prefix\n" + pem + "suffix\n";
  const std::string redacted = dc::redact::redact_text(input);

  EXPECT_EQ(redacted.find("b3BlbnNzaC"), std::string::npos);
  EXPECT_NE(redacted.find("[REDACTED:PRIVATE_KEY]"), std::string::npos);
  EXPECT_NE(redacted.find("prefix"), std::string::npos);
  EXPECT_NE(redacted.find("suffix"), std::string::npos);
}

TEST(RedactTest, RedactsSensitiveEnvVarsAndUrlCredentials) {
  const std::string input = "export API_KEY=\"super-secret-value-123\"\n"
                            "DB_PASSWORD=hunter2pass\n"
                            "\"client_secret\": \"top-secret-999\"\n"
                            "remote=https://alice:my_pass_42@git.example.com/org/repo.git\n";

  const std::string redacted = dc::redact::redact_text(input);
  EXPECT_EQ(redacted.find("super-secret-value-123"), std::string::npos);
  EXPECT_EQ(redacted.find("hunter2pass"), std::string::npos);
  EXPECT_EQ(redacted.find("top-secret-999"), std::string::npos);
  EXPECT_EQ(redacted.find("my_pass_42"), std::string::npos);
  EXPECT_NE(redacted.find("API_KEY=\"[REDACTED]\""), std::string::npos);
  EXPECT_NE(redacted.find("DB_PASSWORD=[REDACTED]"), std::string::npos);
  EXPECT_NE(redacted.find("https://[REDACTED]@git.example.com/org/repo.git"), std::string::npos);
}

TEST(RedactTest, RedactionIsIdempotentWithCombinedTokenAndKeyValue) {
  const std::string gh_tok = std::string("ghp_") + "1234567890abcdef1234";
  const std::string input = "export GITHUB_TOKEN=" + gh_tok + " && ./deploy.sh";
  const std::string once = dc::redact::redact_text(input);
  const std::string twice = dc::redact::redact_text(once);

  EXPECT_EQ(once.find(gh_tok), std::string::npos);
  EXPECT_EQ(once, "export GITHUB_TOKEN=[REDACTED:GITHUB_TOKEN] && ./deploy.sh");
  EXPECT_EQ(twice, once);
}

} // namespace
