#include "ODSKitJsiModule.hpp"

#include <cstring>
#include <string>
#include <vector>

#include "odskit/crypto.hpp"

namespace odskit::rn {

using namespace facebook;

ODSKitJsiHostObject::ODSKitJsiHostObject(std::unique_ptr<odskit::Engine> engine)
    : engine_(std::move(engine)) {}

jsi::Value ODSKitJsiHostObject::get(jsi::Runtime& rt, const jsi::PropNameID& propName) {
    const std::string name = propName.utf8(rt);

    if (name == "pushTouch") {
        return jsi::Function::createFromHostFunction(
            rt, propName, 8,
            [eng = engine_](jsi::Runtime&, const jsi::Value&, const jsi::Value* args, size_t count) -> jsi::Value {
                if (count < 8) return jsi::Value::undefined();
                odskit::TouchEvent ev;
                ev.pointer_id = static_cast<int32_t>(args[0].asNumber());
                ev.phase = static_cast<odskit::TouchPhase>(static_cast<uint8_t>(args[1].asNumber()));
                ev.x = static_cast<float>(args[2].asNumber());
                ev.y = static_cast<float>(args[3].asNumber());
                ev.pressure = static_cast<float>(args[4].asNumber());
                ev.major_axis = static_cast<float>(args[5].asNumber());
                ev.minor_axis = static_cast<float>(args[6].asNumber());
                ev.timestamp_us = static_cast<uint64_t>(args[7].asNumber());
                eng->push_touch(ev);
                return jsi::Value::undefined();
            }
        );
    }

    if (name == "pushKey") {
        return jsi::Function::createFromHostFunction(
            rt, propName, 5,
            [eng = engine_](jsi::Runtime&, const jsi::Value&, const jsi::Value* args, size_t count) -> jsi::Value {
                if (count < 5) return jsi::Value::undefined();
                odskit::KeyEvent k;
                k.char_class = static_cast<odskit::CharClass>(static_cast<uint8_t>(args[0].asNumber()));
                k.provenance = static_cast<odskit::InputProvenance>(static_cast<uint8_t>(args[1].asNumber()));
                k.sensitive_field = args[2].getBool();
                k.down_timestamp_us = static_cast<uint64_t>(args[3].asNumber());
                k.up_timestamp_us = static_cast<uint64_t>(args[4].asNumber());
                eng->push_key(k);
                return jsi::Value::undefined();
            }
        );
    }

    if (name == "recordAppSwitch") {
        return jsi::Function::createFromHostFunction(
            rt, propName, 0,
            [eng = engine_](jsi::Runtime&, const jsi::Value&, const jsi::Value*, size_t) -> jsi::Value {
                eng->record_app_background_switch();
                return jsi::Value::undefined();
            }
        );
    }

    if (name == "collectAndSeal") {
        return jsi::Function::createFromHostFunction(
            rt, propName, 3,
            [eng = engine_](jsi::Runtime& runtime, const jsi::Value&, const jsi::Value* args, size_t count) -> jsi::Value {
                if (count < 1) {
                    throw jsi::JSError(runtime, "collectAndSeal requires action string");
                }
                std::string action = args[0].asString(runtime).utf8(runtime);
                odskit::AttestBinding binding;
                if (count >= 2 && args[1].isString()) {
                    binding.provider = args[1].asString(runtime).utf8(runtime);
                }
                if (count >= 3 && args[2].isString()) {
                    binding.key_id = args[2].asString(runtime).utf8(runtime);
                }
                std::string sealed = eng->collect_and_seal(action, binding);
                return jsi::String::createFromUtf8(runtime, sealed);
            }
        );
    }

    return jsi::Value::undefined();
}

void ODSKitJsiHostObject::install(jsi::Runtime& rt) {
    auto createFn = jsi::Function::createFromHostFunction(
        rt,
        jsi::PropNameID::forAscii(rt, "__odskitCreate"),
        3,
        [](jsi::Runtime& runtime, const jsi::Value&, const jsi::Value* args, size_t count) -> jsi::Value {
            if (count < 3) {
                throw jsi::JSError(runtime, "__odskitCreate(appId, keyId, serverPubKeyHex) requires 3 args");
            }
            odskit::EngineConfig cfg;
            cfg.app_id = args[0].asString(runtime).utf8(runtime);
            cfg.key_id = args[1].asString(runtime).utf8(runtime);
            std::string pkHex = args[2].asString(runtime).utf8(runtime);
            std::vector<uint8_t> pkBytes;
            if (!odskit::crypto::hex_decode(pkHex, pkBytes) || pkBytes.size() != 32) {
                throw jsi::JSError(runtime, "serverPubKeyHex must be 64 hex characters");
            }
            std::memcpy(cfg.server_public_key.data(), pkBytes.data(), 32);
            auto hostObj = std::make_shared<ODSKitJsiHostObject>(std::make_unique<odskit::Engine>(std::move(cfg)));
            return jsi::Object::createFromHostObject(runtime, hostObj);
        }
    );
    rt.global().setProperty(rt, "__odskitCreate", std::move(createFn));
}

} // namespace odskit::rn
