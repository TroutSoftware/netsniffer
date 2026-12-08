#ifndef concepts_5D82E4B7
#define concepts_5D82E4B7

////////////////////////////////////////////////////////////////////////
//
// This file defines generic concepts that are used for snort definitions
//
////////////////////////////////////////////////////////////////////////

// Snort includes
#include <framework/parameter.h>

// System includes
#include <string_view>

// Global includes

// Local includes

// Debug includes

namespace trout::templates {

template <class T>
concept NameConcept =
    requires { typename std::integral_constant<const char *, T::get_name()>; };

template <class T> struct CheckIsName : std::bool_constant<NameConcept<T>> {};

template <class T>
concept HelpTextConcept = requires {
  typename std::integral_constant<const char *, T::get_help_text()>;
};

template <class T>
struct CheckIsHelpText : std::bool_constant<HelpTextConcept<T>> {};

// Concept for general type fields,
// Note: this should only be used by the snort wrapper system
class GenericTypeBaseClass {};

template <class T>
concept TypeConcept = std::derived_from<T, GenericTypeBaseClass>;

template <class T> struct CheckIsType : std::bool_constant<TypeConcept<T>> {};

} // namespace trout::templates

#endif // #ifndef concepts_5D82E4B7
