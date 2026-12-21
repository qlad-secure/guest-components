// SPDX-License-Identifier: Apache-2.0

fn main() -> std::process::ExitCode {
    // Failures expose a fixed code only, never operator input or secret material.
    std::panic::set_hook(Box::new(|_| {}));
    if std::env::args_os().len() != 1 {
        return std::process::ExitCode::FAILURE;
    }
    confidential_data_hub::gcp_production::run_preparation_process()
}
