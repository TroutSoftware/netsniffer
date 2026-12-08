#ifndef string_from_type_AF8AB2C
#define string_from_type_AF8AB2C

////////////////////////////////////////////////////////////////////////
//
// CStringType is a type defined by an asciiz string, the string can be
// retreived as a string_view string, a FixedString is used as way to
// make the string part of the type (compile time)
//
////////////////////////////////////////////////////////////////////////

// Snort includes

// System includes
#include <algorithm>
#include <cassert>
#include <cstddef>
#include <string_view>

// Global includes

// Local includes
#include "concepts.h"

// Debug includes

namespace trout::templates {

template <std::size_t N> struct FixedString {
  char data[N]{};

  consteval FixedString(const char (&str)[N]) {
    assert(N > 0 && str[N - 1] == 0 && "String must be zero terminated");
    std::copy_n(str, N, data);
  }

  constexpr bool is(const char *val) const {
    return std::string_view(data) == std::string_view(val);
  }
};

// Template class that holds a string
template <FixedString str> struct CStringType {
  CStringType() = delete; // This object should never be instantiated
  static consteval const char *get_cstring() { return str.data; }
};

constexpr bool operator==(const char *cs, const std::string_view &sv) {
  std::string_view csv(cs);
  return csv == sv;
}

template <auto N>
constexpr bool operator==(const FixedString<N> ls, const char *rs) {
  return ls.is(rs);
}


}; // namespace trout::templates

#endif // #ifndef string_from_type_AF8AB2C
