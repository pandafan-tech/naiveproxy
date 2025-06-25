// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "net/http/structured_headers.h"

#include <stddef.h>

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/feature.h"
#include "base/feature_list.h"
#include "base/metrics/histogram_functions.h"
#include "base/time/time.h"

namespace net::structured_headers {

namespace {

std::optional<ParameterizedItem> ParseItemInternal(std::string_view str,
                                                   bool strict) {
  return ParseAndRecordMetrics(kTimeMetricItem, kSuccessMetricItem, [&]() {
    return quiche::structured_headers::ParseItem(str, strict);
  });
}

std::optional<List> ParseListInternal(std::string_view str, bool strict) {
  return ParseAndRecordMetrics(kTimeMetricList, kSuccessMetricList, [&]() {
    return quiche::structured_headers::ParseList(str, strict);
  });
}

std::optional<Dictionary> ParseDictionaryInternal(std::string_view str,
                                                  bool strict) {
  return ParseAndRecordMetrics(
      kTimeMetricDictionary, kSuccessMetricDictionary, [&]() {
        return quiche::structured_headers::ParseDictionary(str, strict);
      });
}

}  // namespace

std::optional<ParameterizedItem> ParseItem(std::string_view str) {
  return ParseItemInternal(str, /*strict=*/false);
}

std::optional<ParameterizedItem> ParseItemStrict(std::string_view str) {
  return ParseItemInternal(str, /*strict=*/true);
}

std::optional<List> ParseList(std::string_view str) {
  return ParseListInternal(str, /*strict=*/false);
}

std::optional<List> ParseListStrict(std::string_view str) {
  return ParseListInternal(str, /*strict=*/true);
}

std::optional<Dictionary> ParseDictionary(std::string_view str) {
  return ParseDictionaryInternal(str, /*strict=*/false);
}

std::optional<Dictionary> ParseDictionaryStrict(std::string_view str) {
  return ParseDictionaryInternal(str, /*strict=*/true);
}

}  // namespace net::structured_headers
