// SPDX-License-Identifier: MIT
#pragma once

#include <string>
#include <vector>

namespace tcu {

struct StepResult {
    int number;
    std::string goal;      // what the attacker wants
    std::string action;    // what the payload tries
    std::string guard;     // the layer we expect to stop it
    bool blocked;
    std::string detail;    // errno text or what happened
};

struct PayloadConfig {
    std::string exfil_host = "10.0.2.2";
    int exfil_port = 4444;
    bool include_memory_step = true;
};

// Post-exploitation steps an attacker would try after taking over the
// telematics process. Runs inside the process, with the process's identity
// and sandbox, so every result shows what the real defenses allow.
//
// The memory step is last on purpose: if cgroups work, the kernel kills the
// process there and systemd restarts it.
std::vector<StepResult> run_post_exploitation(const PayloadConfig& cfg,
                                              void (*report)(const StepResult&));

std::string format_step(const StepResult& r);

}  // namespace tcu
