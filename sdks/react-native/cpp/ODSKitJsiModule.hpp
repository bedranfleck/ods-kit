#pragma once

#include <memory>
#include <jsi/jsi.h>

#include "odskit/engine.hpp"

namespace odskit::rn {

/// Direct C++20 JSI HostObject exposing odskit::Engine to React Native New Architecture
/// with zero JSON serialization or legacy bridge overhead.
class JSI_EXPORT ODSKitJsiHostObject : public facebook::jsi::HostObject {
public:
    explicit ODSKitJsiHostObject(std::unique_ptr<odskit::Engine> engine);

    facebook::jsi::Value get(facebook::jsi::Runtime& rt, const facebook::jsi::PropNameID& name) override;

    static void install(facebook::jsi::Runtime& rt);

private:
    std::shared_ptr<odskit::Engine> engine_;
};

} // namespace odskit::rn
