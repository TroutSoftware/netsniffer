#ifndef parameter_optional_param_49FD4F80
#define parameter_optional_param_49FD4F80

// Snort includes

// System includes

// Global includes

// Local includes
#include "parameter_param.h"

// Debug includes

namespace trout::templates {

/**
 * @brief Template to specify an optional parameter in a setting
 *
 * This is the same as Param<...> except it wraps the type in an
 * std::optional, and doesn't let end() return false if the value
 * hasn't been set
 */
template <ParamElementsConcept... list>
class OptionalParam : public Param<list...> {
public:
  /**
   * @brief Function called to validate the sate of the object
   *
   * At the end of the processing of a module config block in the config
   * file, end will be called.  As there might be multiple set's, any
   * resource allocations should not happen until end() is called.
   *
   * @returns True if the paramer wasn't set, or if it was set and
   *          ParameterType::end() returns true, otherwise false
   */
  bool end() { return !*this || (*this && Param<list...>::end()); }

  /**
   * @brief Function to retrieve the value set for this parameter
   *
   * Calls ParameterTypeConcept::get() to retrieve the value of this
   * object if it is set, otherwise a disengaged optional is returned
   *
   */
  decltype(auto) get() {
    std::optional<decltype(Param<list...>::get())> value;

    if (*this) {
      value = Param<list...>::get();
    }

    return value;
  }
};

} // namespace trout::templates
#endif // #ifndef parameter_optional_param_49FD4F80
