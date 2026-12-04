#ifndef DRIFTCHECK_CORE_RESULT_HPP
#define DRIFTCHECK_CORE_RESULT_HPP

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

namespace dc {

enum class ErrorCode {
  InvalidArgument,
  InvalidUtf8,
  PathError,
  IoError,
  PermissionDenied,
  Unsupported,
  NativeAbiMismatch,
  InternalError
};

[[nodiscard]] constexpr std::string_view error_code_name(ErrorCode code) noexcept {
  switch (code) {
  case ErrorCode::InvalidArgument:
    return "invalid_argument";
  case ErrorCode::InvalidUtf8:
    return "invalid_utf8";
  case ErrorCode::PathError:
    return "path_error";
  case ErrorCode::IoError:
    return "io_error";
  case ErrorCode::PermissionDenied:
    return "permission_denied";
  case ErrorCode::Unsupported:
    return "unsupported";
  case ErrorCode::NativeAbiMismatch:
    return "native_abi_mismatch";
  case ErrorCode::InternalError:
    return "internal_error";
  }
  return "unknown";
}

struct Error {
  ErrorCode code{ErrorCode::InternalError};
  std::string message;
  std::string context;
  std::uint32_t native_status{0};

  [[nodiscard]] static Error make(ErrorCode err_code, std::string err_message,
                                  std::string err_context = {},
                                  std::uint32_t err_native_status = 0) {
    return Error{err_code, std::move(err_message), std::move(err_context), err_native_status};
  }

  [[nodiscard]] std::string format() const {
    std::string out{error_code_name(code)};
    out += ": ";
    out += message;
    if (!context.empty()) {
      out += " (context: ";
      out += context;
      out += ')';
    }
    if (native_status != 0U) {
      out += " [native_status=";
      out += std::to_string(native_status);
      out += ']';
    }
    return out;
  }

  [[nodiscard]] friend bool operator==(const Error& lhs, const Error& rhs) noexcept = default;
};

template <typename T, typename E = Error> class [[nodiscard]] Result {
  static_assert(!std::is_reference_v<T>, "Result value type cannot be a reference");
  static_assert(!std::is_reference_v<E>, "Result error type cannot be a reference");

public:
  using value_type = T;
  using error_type = E;

  [[nodiscard]] static Result ok(T val) {
    return Result(std::in_place_index<0>, std::move(val));
  }

  [[nodiscard]] static Result err(E err_val) {
    return Result(std::in_place_index<1>, std::move(err_val));
  }

  template <typename U = T, std::enable_if_t<!std::is_same_v<std::decay_t<U>, E> &&
                                                 !std::is_same_v<std::decay_t<U>, Result> &&
                                                 std::is_constructible_v<T, U&&>,
                                             int> = 0>
  // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions)
  Result(U&& val) : storage_(std::in_place_index<0>, std::forward<U>(val)) {}

  template <typename U = E,
            std::enable_if_t<!std::is_same_v<std::decay_t<U>, T> &&
                                 !std::is_same_v<std::decay_t<U>, Result> &&
                                 std::is_constructible_v<E, U&&> && !std::is_convertible_v<U&&, T>,
                             int> = 0>
  // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions)
  Result(U&& err_val) : storage_(std::in_place_index<1>, std::forward<U>(err_val)) {}

  [[nodiscard]] constexpr bool has_value() const noexcept {
    return storage_.index() == 0;
  }

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return has_value();
  }

  [[nodiscard]] constexpr T& value() & {
    if (!has_value()) {
      throw std::logic_error("dc::Result::value() called on error result");
    }
    return std::get<0>(storage_);
  }

  [[nodiscard]] constexpr const T& value() const& {
    if (!has_value()) {
      throw std::logic_error("dc::Result::value() called on error result");
    }
    return std::get<0>(storage_);
  }

  [[nodiscard]] constexpr T&& value() && {
    if (!has_value()) {
      throw std::logic_error("dc::Result::value() called on error result");
    }
    return std::get<0>(std::move(storage_));
  }

  [[nodiscard]] constexpr E& error() & {
    if (has_value()) {
      throw std::logic_error("dc::Result::error() called on value result");
    }
    return std::get<1>(storage_);
  }

  [[nodiscard]] constexpr const E& error() const& {
    if (has_value()) {
      throw std::logic_error("dc::Result::error() called on value result");
    }
    return std::get<1>(storage_);
  }

  [[nodiscard]] constexpr E&& error() && {
    if (has_value()) {
      throw std::logic_error("dc::Result::error() called on value result");
    }
    return std::get<1>(std::move(storage_));
  }

  template <typename U> [[nodiscard]] T value_or(U&& fallback) const& {
    if (has_value()) {
      return std::get<0>(storage_);
    }
    return static_cast<T>(std::forward<U>(fallback));
  }

  template <typename U> [[nodiscard]] T value_or(U&& fallback) && {
    if (has_value()) {
      return std::get<0>(std::move(storage_));
    }
    return static_cast<T>(std::forward<U>(fallback));
  }

  template <typename Fn> [[nodiscard]] auto map(Fn&& fn) const& {
    using Ret = std::decay_t<std::invoke_result_t<Fn, const T&>>;
    if constexpr (std::is_void_v<Ret>) {
      if (!has_value()) {
        return Result<void, E>::err(std::get<1>(storage_));
      }
      std::forward<Fn>(fn)(std::get<0>(storage_));
      return Result<void, E>::ok();
    } else {
      if (!has_value()) {
        return Result<Ret, E>::err(std::get<1>(storage_));
      }
      return Result<Ret, E>::ok(std::forward<Fn>(fn)(std::get<0>(storage_)));
    }
  }

  template <typename Fn> [[nodiscard]] auto map(Fn&& fn) && {
    using Ret = std::decay_t<std::invoke_result_t<Fn, T&&>>;
    if constexpr (std::is_void_v<Ret>) {
      if (!has_value()) {
        return Result<void, E>::err(std::get<1>(std::move(storage_)));
      }
      std::forward<Fn>(fn)(std::get<0>(std::move(storage_)));
      return Result<void, E>::ok();
    } else {
      if (!has_value()) {
        return Result<Ret, E>::err(std::get<1>(std::move(storage_)));
      }
      return Result<Ret, E>::ok(std::forward<Fn>(fn)(std::get<0>(std::move(storage_))));
    }
  }

  template <typename Fn> [[nodiscard]] auto and_then(Fn&& fn) const& {
    using NextResult = std::decay_t<std::invoke_result_t<Fn, const T&>>;
    if (!has_value()) {
      return NextResult::err(std::get<1>(storage_));
    }
    return std::forward<Fn>(fn)(std::get<0>(storage_));
  }

  template <typename Fn> [[nodiscard]] auto and_then(Fn&& fn) && {
    using NextResult = std::decay_t<std::invoke_result_t<Fn, T&&>>;
    if (!has_value()) {
      return NextResult::err(std::get<1>(std::move(storage_)));
    }
    return std::forward<Fn>(fn)(std::get<0>(std::move(storage_)));
  }

private:
  template <std::size_t Index, typename Arg>
  explicit Result(std::in_place_index_t<Index> tag, Arg&& arg)
      : storage_(tag, std::forward<Arg>(arg)) {}

  std::variant<T, E> storage_;
};

template <typename E> class [[nodiscard]] Result<void, E> {
  static_assert(!std::is_reference_v<E>, "Result error type cannot be a reference");

public:
  using value_type = void;
  using error_type = E;

  [[nodiscard]] static Result ok() {
    return Result();
  }

  [[nodiscard]] static Result err(E err_val) {
    return Result(std::move(err_val));
  }

  // NOLINTNEXTLINE(google-explicit-constructor,hicpp-explicit-conversions)
  Result(E err_val) : error_(std::move(err_val)) {}

  [[nodiscard]] constexpr bool has_value() const noexcept {
    return !error_.has_value();
  }

  [[nodiscard]] constexpr explicit operator bool() const noexcept {
    return has_value();
  }

  [[nodiscard]] constexpr E& error() & {
    if (has_value()) {
      throw std::logic_error("dc::Result<void>::error() called on ok result");
    }
    return *error_;
  }

  [[nodiscard]] constexpr const E& error() const& {
    if (has_value()) {
      throw std::logic_error("dc::Result<void>::error() called on ok result");
    }
    return *error_;
  }

  [[nodiscard]] constexpr E&& error() && {
    if (has_value()) {
      throw std::logic_error("dc::Result<void>::error() called on ok result");
    }
    return *std::move(error_);
  }

  template <typename Fn> [[nodiscard]] auto and_then(Fn&& fn) const& {
    using NextResult = std::decay_t<std::invoke_result_t<Fn>>;
    if (!has_value()) {
      return NextResult::err(*error_);
    }
    return std::forward<Fn>(fn)();
  }

  template <typename Fn> [[nodiscard]] auto and_then(Fn&& fn) && {
    using NextResult = std::decay_t<std::invoke_result_t<Fn>>;
    if (!has_value()) {
      return NextResult::err(*std::move(error_));
    }
    return std::forward<Fn>(fn)();
  }

private:
  Result() = default;

  std::optional<E> error_;
};

} // namespace dc

#endif // DRIFTCHECK_CORE_RESULT_HPP
