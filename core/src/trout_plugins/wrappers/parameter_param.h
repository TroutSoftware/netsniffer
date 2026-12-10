#ifndef parameter_param_882F60D4
#define parameter_param_882F60D4

////////////////////////////////////////////////////////////////////////
//
// The Param template is defining a non-specialized parameter (ie. a
// standard parameter, like a bool, integer etc.., but not like a
// logger, or other "inteligent" parameters)
//
////////////////////////////////////////////////////////////////////////

// Snort includes

// System includes

// Global includes

// Local includes
#include "concepts.h"
#include "help_text.h"
#include "name.h"
#include "parameter_concepts.h"
#include "parameter_param_default_value.h"
#include "parameter_param_range.h"
#include "parameter_param_types.h"

// Debug includes

namespace trout::templates {

/**
 * @brief Template class that defines a single snort setting/configuration
 *
 * This template class should be given a list of properties that is used
 * to generate the snort configuration for the parameter, and parsing it
 * as well as storing the value of it.
 *
 * If a parameter of this class isn't given a default value, it must be
 * set by the snort configuration, it will return false on the end call
 * if not set.
 *
 */
template <ParamElementsConcept... list> class Param {
  [[maybe_unused]] static const auto count_of_all_elements = sizeof...(list);
  [[maybe_unused]] static const auto count_of_name_elements =
      (0 + ... + NameConcept<list>);
  [[maybe_unused]] static const auto count_of_help_text_elements =
      (0 + ... + HelpTextConcept<list>);
  [[maybe_unused]] static const auto count_of_type_elements =
      (0 + ... + ParameterTypeConcept<list>);
  [[maybe_unused]] static const auto count_of_default_value_elements =
      (0 + ... + DefaultValueConcept<list>);
  [[maybe_unused]] static const auto count_of_range_elements =
      (0 + ... + RangeConcept<list>);

  // Required fields
  static_assert(count_of_name_elements == 1,
                "You need to supply excactly one Name parameter");
  static_assert(count_of_help_text_elements == 1,
                "You need to supply excactly one HelpText parameter");
  static_assert(count_of_type_elements == 1,
                "You need to supply exactly one Type parameter");

  // Optional fields
  static_assert(count_of_default_value_elements <= 1,
                "You can't specify more than one default parameter");
  static_assert(count_of_range_elements <= 1,
                "You can't supply more than one range parameter");

  // Templates for finding specific element type
  template <template <typename> class Predicate, typename... Ts>
  struct FindMatch {
    static_assert(false, "FindMatch couldn't find the type requested");
  };

  template <template <typename> class Predicate, typename T, typename... Rest>
  struct FindMatch<Predicate, T, Rest...>
      : std::conditional_t<Predicate<T>::value, std::type_identity<T>,
                           FindMatch<Predicate, Rest...>> {};

  template <template <typename> class Predicate>
  using FindType = typename FindMatch<Predicate, list...>::type;

  // Extractor functions for elements where we from the preconditions know there
  // must be exactly one of
  static consteval const char *get_name() {
    return FindType<CheckIsName>::get_name();
  }

  static consteval snort::Parameter::Type get_type() {
    return FindType<CheckIsParameterType>::get_type();
  }

  static consteval const char *get_help_text() {
    return FindType<CheckIsHelpText>::get_help_text();
  }

  // Extractor functions for elements where we might need a value and
  // know there can only be one
  static consteval void *get_range() {
    if constexpr (count_of_range_elements) {
      return FindType<CheckIsRange>::get_range();
    } else {
      return nullptr;
    }
  }

  static consteval const char *get_default_value() {
    if constexpr (count_of_default_value_elements) {
      return FindType<CheckIsDefaultValue>::get_default_value();
    } else {
      return nullptr;
    }
  }

  /// Keeps an instance of each class given to us as template parameter
  std::tuple<list...> data;

  /// Is set to true when this parameter is given a value
  bool is_set = false;

public:
  // Static functions operating on the type it self

  static snort::Parameter generate_snort_def() {
    return snort::Parameter{get_name(), get_type(), get_range(),
                            get_default_value(), get_help_text()};
  }

  template <FixedString name> static consteval bool is() {
    return name == get_name();
  }

  // Non-static functions operating on instances of the type
  /**
   * @brief Lets an instance evaluate to true if it's value is set
   */
  explicit operator bool() const { return is_set; }

  /**
   * @brief Function called by the ParamList to set individual values
   *
   * The function first checks if the name from snort matches the name
   * given to this parameter, if the name matches,
   * ParameterTypeConcept::set(val) is then called on instance stored
   * in this Param class.
   *
   * @param[in] name The name given to the parameter in the config file
   * @param[in] val The value object for the name
   *
   * @return true If the named matched NameConcept::get_name() and
   *              ParameterTypeConcept::set() returned true, otherwise
   *              this function will return false
   */
  bool set(const std::string_view &name, snort::Value &val) {

    if (std::get<FindType<CheckIsName>>(data).get_name() == name) {

      // Remember the last set state
      is_set = std::get<FindType<CheckIsParameterType>>(data).set(val);

      return is_set;
    }

    // The parameter wasn't for us
    return false;
  }

  /**
   * @brief Function called to validate the sate of the object
   *
   * At the end of the processing of a module config block in the config
   * file, end will be called.  As there might be multiple set's, any
   * resource allocations should not happen until end() is called.
   *
   * @returns True if the parameter was set and ParameterType::end()
   *          returns true, false will be returned in all other cases
   */
  bool end() {
    return is_set && std::get<FindType<CheckIsParameterType>>(data).end();
  }

  /**
   * @brief Function to retrieve the value set for this parameter
   *
   * Calls ParameterTypeConcept::get() to retrieve the value of this
   * object.
   *
   * The function will assert if set hasn't been called
   */
  decltype(auto) get() {
    assert(is_set);
    // Parenthesis matters...
    return (std::get<FindType<CheckIsParameterType>>(data).get());
  }
};

}; // namespace trout::templates

#endif // #ifndef parameter_param_882F60D4
