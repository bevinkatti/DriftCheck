#include "driftcheck/core/result.hpp"

#include <gtest/gtest.h>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

TEST(ResultTest, HoldsValueAndSupportsAccessors) {
  const auto res = dc::Result<int>::ok(42);
  EXPECT_TRUE(res.has_value());
  EXPECT_TRUE(static_cast<bool>(res));
  EXPECT_EQ(res.value(), 42);
  EXPECT_EQ(res.value_or(99), 42);
  EXPECT_THROW(static_cast<void>(res.error()), std::logic_error);
}

TEST(ResultTest, HoldsStructuredError) {
  const dc::Result<int> res =
      dc::Error::make(dc::ErrorCode::InvalidUtf8, "bad byte sequence", "arg[1]", 1113U);

  EXPECT_FALSE(res.has_value());
  EXPECT_FALSE(static_cast<bool>(res));
  EXPECT_EQ(res.error().code, dc::ErrorCode::InvalidUtf8);
  EXPECT_EQ(res.error().message, "bad byte sequence");
  EXPECT_EQ(res.error().context, "arg[1]");
  EXPECT_EQ(res.error().native_status, 1113U);
  EXPECT_EQ(res.value_or(7), 7);
  EXPECT_THROW(static_cast<void>(res.value()), std::logic_error);

  const std::string formatted = res.error().format();
  EXPECT_NE(formatted.find("invalid_utf8"), std::string::npos);
  EXPECT_NE(formatted.find("bad byte sequence"), std::string::npos);
  EXPECT_NE(formatted.find("arg[1]"), std::string::npos);
  EXPECT_NE(formatted.find("1113"), std::string::npos);
}

TEST(ResultTest, SupportsMoveOnlyTypes) {
  dc::Result<std::unique_ptr<int>> res = std::make_unique<int>(123);
  ASSERT_TRUE(res.has_value());
  std::unique_ptr<int> ptr = std::move(res).value();
  ASSERT_NE(ptr, nullptr);
  EXPECT_EQ(*ptr, 123);
}

TEST(ResultTest, SupportsSameValueAndErrorTypeViaFactoryMethods) {
  const auto ok_res = dc::Result<std::string, std::string>::ok("success");
  const auto err_res = dc::Result<std::string, std::string>::err("failure");

  EXPECT_TRUE(ok_res.has_value());
  EXPECT_EQ(ok_res.value(), "success");
  EXPECT_FALSE(err_res.has_value());
  EXPECT_EQ(err_res.error(), "failure");
}

TEST(ResultTest, MapAndAndThenPropagateValuesAndErrors) {
  const dc::Result<int> initial = 10;
  const auto chained =
      initial.map([](int v) { return v * 2; }).and_then([](int v) -> dc::Result<std::string> {
        return std::to_string(v);
      });
  ASSERT_TRUE(chained.has_value());
  EXPECT_EQ(chained.value(), "20");

  const dc::Result<int> failed = dc::Error::make(dc::ErrorCode::IoError, "disk read failed");
  bool callback_ran = false;
  const auto propagated = failed
                              .map([&callback_ran](int v) {
                                callback_ran = true;
                                return v + 1;
                              })
                              .and_then([&callback_ran](int v) -> dc::Result<int> {
                                callback_ran = true;
                                return v + 2;
                              });
  EXPECT_FALSE(callback_ran);
  ASSERT_FALSE(propagated.has_value());
  EXPECT_EQ(propagated.error().code, dc::ErrorCode::IoError);
}

TEST(ResultTest, VoidSpecializationWorks) {
  const dc::Result<void> ok_void = dc::Result<void>::ok();
  EXPECT_TRUE(ok_void.has_value());
  EXPECT_THROW(static_cast<void>(ok_void.error()), std::logic_error);

  const auto next = ok_void.and_then([]() -> dc::Result<int> { return 55; });
  ASSERT_TRUE(next.has_value());
  EXPECT_EQ(next.value(), 55);

  const dc::Result<void> err_void = dc::Error::make(dc::ErrorCode::PermissionDenied, "denied");
  EXPECT_FALSE(err_void.has_value());
  EXPECT_EQ(err_void.error().code, dc::ErrorCode::PermissionDenied);
}

} // namespace
