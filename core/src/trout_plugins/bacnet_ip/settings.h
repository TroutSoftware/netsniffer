#ifndef settings_8234E7BF
#define settings_8234E7BF

// Snort includes

// System includes

// Global includes
#include <trout_plugins/wrappers/parameter_param.h>
#include <trout_plugins/wrappers/parameter_param_list.h>

// Local includes

// Debug includes

namespace bacnet_ip {

using namespace trout::templates;

// clang-format off
using Settings = ParamList< Param<  Name<"ignore_version">,
                                    Type<ParameterType::Bool>,
                                    DefaultValue<"true">,
                                    HelpText<"Tries to parse messages, even if the version number isn't supported">>>;
// clang-format on

} // namespace bacnet_ip

#endif // #ifndef settings_8234E7BF
