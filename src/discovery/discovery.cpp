#include "driftcheck/discovery/discovery.hpp"

#include "driftcheck/core/utf8.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <queue>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace dc::discovery {

namespace {

[[nodiscard]] std::string to_lower_ascii(std::string_view input) {
  std::string out(input);
  std::ranges::transform(out, out.begin(), [](char ch) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  });
  return out;
}

[[nodiscard]] bool contains_ci(std::string_view haystack, std::string_view needle) {
  const std::string lower_hay = to_lower_ascii(haystack);
  const std::string lower_needle = to_lower_ascii(needle);
  return lower_hay.find(lower_needle) != std::string::npos;
}

// Default exclusion list for VCS metadata, generated build outputs, IDE state,
// and vendored/virtual environment directories when encountered as
// subdirectories inside the scanned root. Never applied to the scan root itself.
[[nodiscard]] bool is_default_excluded_directory(std::string_view dir_name) noexcept {
  static constexpr std::array<std::string_view, 16> kExcludedNames = {
      ".git",          ".hg",          ".svn",  "build", "out",         "dist",
      "target",        "node_modules", ".venv", "venv",  "__pycache__", ".mypy_cache",
      ".pytest_cache", ".cache",       ".vs",   ".idea"};
  if (dir_name.starts_with("cmake-build-")) {
    return true;
  }
  return std::ranges::any_of(kExcludedNames,
                             [dir_name](std::string_view entry) { return dir_name == entry; });
}

[[nodiscard]] std::string normalize_relative_posix(std::string rel) {
  for (char& ch : rel) {
    if (ch == '\\') {
      ch = '/';
    }
  }
  while (rel.starts_with("./")) {
    rel.erase(0U, 2U);
  }
  while (rel.size() > 1U && rel.back() == '/') {
    rel.pop_back();
  }
  return rel;
}

[[nodiscard]] std::vector<std::string>
normalize_excluded_patterns(const std::vector<std::string>& raw_patterns) {
  std::vector<std::string> normalized;
  normalized.reserve(raw_patterns.size());
  for (const std::string& raw : raw_patterns) {
    std::string pat = normalize_relative_posix(raw);
    while (!pat.empty() && pat.front() == '/') {
      pat.erase(0U, 1U);
    }
    if (!pat.empty() && pat != ".") {
      normalized.push_back(std::move(pat));
    }
  }
  return normalized;
}

[[nodiscard]] bool is_custom_excluded_directory(std::string_view dir_name,
                                                std::string_view rel_path,
                                                const std::vector<std::string>& patterns) noexcept {
  return std::ranges::any_of(patterns, [dir_name, rel_path](const std::string& pat) {
    if (pat.find('/') == std::string::npos) {
      return dir_name == pat || rel_path == pat;
    }
    return rel_path == pat || (rel_path.size() > pat.size() && rel_path.starts_with(pat) &&
                               rel_path[pat.size()] == '/');
  });
}

[[nodiscard]] bool is_safe_relative_path(std::string_view rel) noexcept {
  if (rel.empty() || rel == "." || rel == ".." || rel.starts_with("../") || rel.starts_with("/")) {
    return false;
  }
  return rel.find("/../") == std::string_view::npos && !rel.ends_with("/..");
}

[[nodiscard]] Result<std::string> read_bounded_file(const std::filesystem::path& path,
                                                    std::size_t max_bytes) {
  const std::filesystem::path fs_path = dc::utf8::to_filesystem_access_path(path);
  std::ifstream ifs(fs_path, std::ios::binary);
  if (!ifs.is_open()) {
    return Error::make(ErrorCode::IoError, "Unable to open manifest file for passive inspection");
  }

  std::string content;
  content.resize(max_bytes);
  ifs.read(content.data(), static_cast<std::streamsize>(max_bytes));
  const std::streamsize bytes_read = ifs.gcount();
  content.resize(bytes_read > 0 ? static_cast<std::size_t>(bytes_read) : 0U);
  return content;
}

struct DiscoveryCollectors {
  std::set<std::string> languages;
  std::set<std::string> build_systems;
  std::set<std::string> manifests;
  std::set<std::string> test_frameworks;
  std::set<std::string> ci_configs;
  std::vector<std::string> warnings;
};

void classify_by_extension(std::string_view ext_lower, DiscoveryCollectors& out) {
  if (ext_lower == ".c") {
    out.languages.insert("c");
  } else if (ext_lower == ".cpp" || ext_lower == ".cc" || ext_lower == ".cxx" ||
             ext_lower == ".hpp" || ext_lower == ".hh" || ext_lower == ".hxx") {
    out.languages.insert("cpp");
  } else if (ext_lower == ".rs") {
    out.languages.insert("rust");
  } else if (ext_lower == ".py" || ext_lower == ".pyi") {
    out.languages.insert("python");
  } else if (ext_lower == ".js" || ext_lower == ".mjs" || ext_lower == ".cjs") {
    out.languages.insert("javascript");
  } else if (ext_lower == ".ts" || ext_lower == ".mts" || ext_lower == ".cts" ||
             ext_lower == ".tsx") {
    out.languages.insert("typescript");
  } else if (ext_lower == ".cmake") {
    out.languages.insert("cmake");
  } else if (ext_lower == ".sh" || ext_lower == ".bash" || ext_lower == ".zsh") {
    out.languages.insert("shell");
  } else if (ext_lower == ".ps1" || ext_lower == ".psm1") {
    out.languages.insert("powershell");
  }
}

void inspect_cmake_manifest(const std::filesystem::path& file_path, std::string_view rel_path,
                            std::size_t max_bytes, DiscoveryCollectors& out) {
  auto text_res = read_bounded_file(file_path, max_bytes);
  if (!text_res) {
    out.warnings.push_back("Unable to read " + std::string(rel_path));
    return;
  }
  const std::string& content = text_res.value();
  if (contains_ci(content, "enable_testing") || contains_ci(content, "include(ctest)")) {
    out.test_frameworks.insert("ctest");
  }
  if (contains_ci(content, "googletest") || contains_ci(content, "gtest")) {
    out.test_frameworks.insert("googletest");
  }
  if (contains_ci(content, "languages c)") || contains_ci(content, "languages c ") ||
      contains_ci(content, "languages cxx c")) {
    out.languages.insert("c");
  }
  if (contains_ci(content, "cxx")) {
    out.languages.insert("cpp");
  }
}

void inspect_pyproject_manifest(const std::filesystem::path& file_path, std::string_view rel_path,
                                std::size_t max_bytes, DiscoveryCollectors& out) {
  auto text_res = read_bounded_file(file_path, max_bytes);
  if (!text_res) {
    out.warnings.push_back("Unable to read " + std::string(rel_path));
    return;
  }
  if (contains_ci(text_res.value(), "pytest")) {
    out.test_frameworks.insert("pytest");
  }
}

void inspect_package_json_manifest(const std::filesystem::path& file_path,
                                   std::string_view rel_path, std::size_t max_bytes,
                                   DiscoveryCollectors& out) {
  auto text_res = read_bounded_file(file_path, max_bytes);
  if (!text_res) {
    out.warnings.push_back("Unable to read " + std::string(rel_path));
    return;
  }

  const auto parsed = nlohmann::json::parse(text_res.value(), nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) {
    out.warnings.push_back("Malformed JSON in " + std::string(rel_path));
    return;
  }

  auto check_dep_map = [&out](const nlohmann::json& obj) {
    if (!obj.is_object()) {
      return;
    }
    if (obj.contains("typescript")) {
      out.languages.insert("typescript");
    }
    if (obj.contains("jest")) {
      out.test_frameworks.insert("jest");
    }
    if (obj.contains("vitest")) {
      out.test_frameworks.insert("vitest");
    }
  };

  if (parsed.contains("dependencies")) {
    check_dep_map(parsed.at("dependencies"));
  }
  if (parsed.contains("devDependencies")) {
    check_dep_map(parsed.at("devDependencies"));
  }
}

void inspect_workflow_file(const std::filesystem::path& file_path, std::string_view rel_path,
                           std::size_t max_bytes, DiscoveryCollectors& out) {
  out.ci_configs.emplace(rel_path);
  auto text_res = read_bounded_file(file_path, max_bytes);
  if (!text_res) {
    out.warnings.push_back("Unable to read CI workflow " + std::string(rel_path));
    return;
  }
  const std::string& content = text_res.value();
  if (content.empty()) {
    out.warnings.push_back("Empty CI workflow file: " + std::string(rel_path));
    return;
  }
  if (content.find('\0') != std::string::npos || !dc::utf8::validate(content)) {
    out.warnings.push_back("Non-UTF-8 or binary content in CI workflow: " + std::string(rel_path));
  }
}

void inspect_special_file(const std::filesystem::path& file_path, std::string_view filename,
                          std::string_view rel_path, std::size_t max_manifest_bytes,
                          DiscoveryCollectors& out) {
  const std::string lower_name = to_lower_ascii(filename);
  const std::string lower_rel = to_lower_ascii(rel_path);

  if (lower_rel.starts_with(".github/workflows/") &&
      (lower_name.ends_with(".yml") || lower_name.ends_with(".yaml"))) {
    inspect_workflow_file(file_path, rel_path, max_manifest_bytes, out);
  }

  if (filename == "CMakeLists.txt") {
    out.languages.insert("cmake");
    out.build_systems.insert("cmake");
    out.manifests.emplace(rel_path);
    inspect_cmake_manifest(file_path, rel_path, max_manifest_bytes, out);
  } else if (filename == "CMakePresets.json") {
    out.build_systems.insert("cmake");
    out.manifests.emplace(rel_path);
  } else if (filename == "Makefile" || filename == "GNUmakefile") {
    out.build_systems.insert("make");
    out.manifests.emplace(rel_path);
  } else if (filename == "build.ninja") {
    out.build_systems.insert("ninja");
    out.manifests.emplace(rel_path);
  } else if (filename == "Cargo.toml") {
    out.languages.insert("rust");
    out.build_systems.insert("cargo");
    out.test_frameworks.insert("cargo-test");
    out.manifests.emplace(rel_path);
  } else if (filename == "Cargo.lock") {
    out.manifests.emplace(rel_path);
  } else if (filename == "pyproject.toml") {
    out.languages.insert("python");
    out.build_systems.insert("python");
    out.manifests.emplace(rel_path);
    inspect_pyproject_manifest(file_path, rel_path, max_manifest_bytes, out);
  } else if (filename == "setup.py" || filename == "setup.cfg" || filename == "requirements.txt" ||
             filename == "poetry.lock" || filename == "uv.lock") {
    out.languages.insert("python");
    out.build_systems.insert("python");
    out.manifests.emplace(rel_path);
  } else if (filename == "package.json") {
    out.languages.insert("javascript");
    out.build_systems.insert("npm");
    out.manifests.emplace(rel_path);
    inspect_package_json_manifest(file_path, rel_path, max_manifest_bytes, out);
  } else if (filename == "package-lock.json") {
    out.build_systems.insert("npm");
    out.manifests.emplace(rel_path);
  } else if (filename == "pnpm-lock.yaml" || filename == "pnpm-workspace.yaml") {
    out.build_systems.insert("pnpm");
    out.manifests.emplace(rel_path);
  } else if (filename == "yarn.lock") {
    out.build_systems.insert("yarn");
    out.manifests.emplace(rel_path);
  } else if (filename == "tsconfig.json") {
    out.languages.insert("typescript");
    out.manifests.emplace(rel_path);
  } else if (filename == "pytest.ini" || filename == "conftest.py") {
    out.languages.insert("python");
    out.test_frameworks.insert("pytest");
  } else if (lower_name.starts_with("jest.config.")) {
    out.test_frameworks.insert("jest");
  } else if (lower_name.starts_with("vitest.config.")) {
    out.test_frameworks.insert("vitest");
  }
}

void detect_git_repo_root(const std::filesystem::path& start_dir, std::string& out_repo_root,
                          bool& out_git_detected) {
  std::filesystem::path current = start_dir;
  for (std::size_t hop = 0; hop < 64U; ++hop) {
    std::error_code ec;
    const std::filesystem::path git_marker = dc::utf8::to_filesystem_access_path(current / ".git");
    if (std::filesystem::exists(git_marker, ec)) {
      auto display_res = dc::utf8::canonical_display_utf8(current);
      if (display_res) {
        out_repo_root = std::move(display_res).value();
      }
      out_git_detected = true;
      return;
    }
    const std::filesystem::path parent = current.parent_path();
    if (parent.empty() || parent == current) {
      break;
    }
    current = parent;
  }
}

struct QueueDir {
  std::filesystem::path abs_path;
  std::string rel_prefix;
  std::size_t depth{0};
};

struct TraversalState {
  DiscoverySummary summary;
  DiscoveryCollectors collectors;
  std::vector<ScannedEntry> entries;
  std::vector<std::string> custom_excludes;
  std::set<std::filesystem::path> visited_dirs;
  std::queue<QueueDir> queue;
  std::size_t seen_entries{0};
};

[[nodiscard]] Result<std::filesystem::path>
resolve_target_root(const std::filesystem::path& raw_path, std::string_view utf8_path) {
  const std::filesystem::path access_root = dc::utf8::to_filesystem_access_path(raw_path);
  std::error_code ec;
  const std::filesystem::file_status root_sym_status =
      std::filesystem::symlink_status(access_root, ec);
  if (ec || !std::filesystem::exists(root_sym_status)) {
    return Error::make(ErrorCode::IoError, "Target directory does not exist",
                       std::string(utf8_path), static_cast<std::uint32_t>(ec.value()));
  }

  if (std::filesystem::is_symlink(root_sym_status)) {
    const std::filesystem::file_status root_status = std::filesystem::status(access_root, ec);
    if (ec || !std::filesystem::is_directory(root_status)) {
      return Error::make(ErrorCode::PathError, "Target path is not a directory",
                         std::string(utf8_path));
    }
  } else if (!std::filesystem::is_directory(root_sym_status)) {
    return Error::make(ErrorCode::PathError, "Target path is not a directory",
                       std::string(utf8_path));
  }

  std::filesystem::path canonical_root = std::filesystem::weakly_canonical(access_root, ec);
  if (ec || canonical_root.empty()) {
    canonical_root = access_root;
  }
  return canonical_root;
}

void record_symlink_entry(const std::filesystem::directory_entry& entry, std::string_view filename,
                          std::string_view rel_path, const QueueDir& current,
                          TraversalState& state) {
  ++state.summary.symlinks_skipped;
  state.collectors.warnings.push_back("Skipped symlink without following: " +
                                      std::string(rel_path));
  std::error_code link_ec;
  const std::filesystem::path target =
      std::filesystem::read_symlink(dc::utf8::to_filesystem_access_path(entry.path()), link_ec);
  std::string target_utf8;
  if (!link_ec && !target.empty()) {
    auto target_res = dc::utf8::path_to_utf8(target);
    if (target_res) {
      target_utf8 = std::move(target_res).value();
    }
  }
  ScannedEntry scanned;
  scanned.relative_path = std::string(rel_path);
  scanned.parent_dir = current.rel_prefix;
  scanned.name = std::string(filename);
  scanned.kind = EntryKind::Symlink;
  scanned.symlink_target = std::move(target_utf8);
  state.entries.push_back(std::move(scanned));
}

void record_directory_entry(const std::filesystem::directory_entry& entry,
                            std::string_view filename, std::string_view rel_path,
                            const QueueDir& current, const DiscoveryOptions& options,
                            TraversalState& state) {
  if (filename == ".git") {
    state.summary.git_repo_detected = true;
  }
  if ((options.use_default_exclusions && is_default_excluded_directory(filename)) ||
      is_custom_excluded_directory(filename, rel_path, state.custom_excludes)) {
    ++state.summary.excluded_directories;
    return;
  }
  if (filename == ".git") {
    return;
  }
  ScannedEntry scanned;
  scanned.relative_path = std::string(rel_path);
  scanned.parent_dir = current.rel_prefix;
  scanned.name = std::string(filename);
  scanned.kind = EntryKind::Directory;
  state.entries.push_back(std::move(scanned));
  if (current.depth + 1U > options.max_depth) {
    state.collectors.warnings.push_back("Max traversal depth reached at: " + std::string(rel_path));
    return;
  }
  std::error_code canon_ec;
  std::filesystem::path sub_canon = std::filesystem::weakly_canonical(entry.path(), canon_ec);
  if (canon_ec || sub_canon.empty()) {
    sub_canon = entry.path();
  }
  if (!state.visited_dirs.insert(sub_canon).second) {
    state.collectors.warnings.push_back("Skipped directory cycle at: " + std::string(rel_path));
    return;
  }
  state.queue.push(QueueDir{.abs_path = std::move(sub_canon),
                            .rel_prefix = std::string(rel_path),
                            .depth = current.depth + 1U});
}

void handle_directory_entry(const std::filesystem::directory_entry& entry,
                            std::string_view filename, std::string_view rel_path,
                            const QueueDir& current, const DiscoveryOptions& options,
                            TraversalState& state) {
  std::error_code sym_ec;
  const std::filesystem::file_status sym_status = entry.symlink_status(sym_ec);
  if (sym_ec) {
    ++state.summary.unreadable_entries;
    return;
  }

  if (std::filesystem::is_symlink(sym_status)) {
    record_symlink_entry(entry, filename, rel_path, current, state);
    return;
  }

  if (std::filesystem::is_directory(sym_status)) {
    record_directory_entry(entry, filename, rel_path, current, options, state);
    return;
  }

  if (std::filesystem::is_regular_file(sym_status)) {
    ++state.summary.files_scanned;
    ScannedEntry scanned;
    scanned.relative_path = std::string(rel_path);
    scanned.parent_dir = current.rel_prefix;
    scanned.name = std::string(filename);
    scanned.kind = EntryKind::File;
    state.entries.push_back(std::move(scanned));
    auto ext_res = dc::utf8::path_to_utf8(entry.path().extension());
    if (ext_res) {
      classify_by_extension(to_lower_ascii(ext_res.value()), state.collectors);
    }
    inspect_special_file(entry.path(), filename, rel_path, options.max_manifest_bytes,
                         state.collectors);
  }
}

void scan_single_directory(const QueueDir& current, const DiscoveryOptions& options,
                           TraversalState& state) {
  ++state.summary.directories_scanned;
  const std::filesystem::path iter_dir = dc::utf8::to_filesystem_access_path(current.abs_path);
  std::error_code dir_ec;
  std::filesystem::directory_iterator it(
      iter_dir, std::filesystem::directory_options::skip_permission_denied, dir_ec);
  if (dir_ec) {
    ++state.summary.unreadable_entries;
    state.collectors.warnings.push_back("Unable to list directory: " +
                                        (current.rel_prefix.empty() ? "." : current.rel_prefix));
    return;
  }

  for (; it != std::filesystem::directory_iterator{}; it.increment(dir_ec)) {
    if (dir_ec) {
      ++state.summary.unreadable_entries;
      return;
    }
    if (state.seen_entries >= options.max_entries) {
      state.collectors.warnings.push_back("Discovery entry cap reached (" +
                                          std::to_string(options.max_entries) + ")");
      return;
    }
    ++state.seen_entries;

    const auto& entry = *it;
    auto name_utf8_res = dc::utf8::path_to_utf8(entry.path().filename());
    if (!name_utf8_res) {
      ++state.summary.unreadable_entries;
      continue;
    }
    const std::string& filename = name_utf8_res.value();
    const std::string rel_path = normalize_relative_posix(
        current.rel_prefix.empty() ? filename : (current.rel_prefix + "/" + filename));
    if (!is_safe_relative_path(rel_path)) {
      ++state.summary.unreadable_entries;
      continue;
    }
    handle_directory_entry(entry, filename, rel_path, current, options, state);
  }
}

} // namespace

Result<DiscoveryData> discover_repository_detailed(const std::filesystem::path& target_path,
                                                   const DiscoveryOptions& options) {
  if (target_path.empty()) {
    return Error::make(ErrorCode::InvalidArgument, "Target repository path cannot be empty");
  }

  auto utf8_target_res = dc::utf8::path_to_utf8(target_path);
  if (!utf8_target_res) {
    return Result<DiscoveryData>::err(std::move(utf8_target_res).error());
  }

  auto root_res = resolve_target_root(target_path, utf8_target_res.value());
  if (!root_res) {
    return Result<DiscoveryData>::err(std::move(root_res).error());
  }
  const std::filesystem::path canonical_root = std::move(root_res).value();

  TraversalState state;
  state.custom_excludes = normalize_excluded_patterns(options.excluded_dirs);
  auto display_target_res = dc::utf8::canonical_display_utf8(canonical_root);
  state.summary.target_path =
      display_target_res ? std::move(display_target_res).value() : utf8_target_res.value();
  state.summary.repo_root = state.summary.target_path;
  detect_git_repo_root(canonical_root, state.summary.repo_root, state.summary.git_repo_detected);

  state.visited_dirs.insert(canonical_root);
  state.queue.push(QueueDir{.abs_path = canonical_root, .rel_prefix = {}, .depth = 0U});

  while (!state.queue.empty() && state.seen_entries < options.max_entries) {
    const QueueDir current = std::move(state.queue.front());
    state.queue.pop();
    scan_single_directory(current, options, state);
  }

  state.summary.languages.assign(state.collectors.languages.begin(),
                                 state.collectors.languages.end());
  state.summary.build_systems.assign(state.collectors.build_systems.begin(),
                                     state.collectors.build_systems.end());
  state.summary.manifests.assign(state.collectors.manifests.begin(),
                                 state.collectors.manifests.end());
  state.summary.test_frameworks.assign(state.collectors.test_frameworks.begin(),
                                       state.collectors.test_frameworks.end());
  state.summary.ci_configs.assign(state.collectors.ci_configs.begin(),
                                  state.collectors.ci_configs.end());
  std::ranges::sort(state.collectors.warnings);
  state.summary.warnings = std::move(state.collectors.warnings);

  std::ranges::sort(state.entries, [](const ScannedEntry& lhs, const ScannedEntry& rhs) {
    if (lhs.relative_path != rhs.relative_path) {
      return lhs.relative_path < rhs.relative_path;
    }
    return static_cast<std::uint8_t>(lhs.kind) < static_cast<std::uint8_t>(rhs.kind);
  });

  DiscoveryData data;
  data.summary = std::move(state.summary);
  data.resolved_root = canonical_root;
  data.entries = std::move(state.entries);
  return data;
}

Result<DiscoverySummary> discover_repository(const std::filesystem::path& target_path,
                                             const DiscoveryOptions& options) {
  auto detailed = discover_repository_detailed(target_path, options);
  if (!detailed) {
    return Result<DiscoverySummary>::err(std::move(detailed).error());
  }
  return std::move(detailed).value().summary;
}

} // namespace dc::discovery
