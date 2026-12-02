use near_sdk::borsh::BorshDeserialize;
use near_sdk::{
    env, ext_contract, near, near_bindgen, AccountId, Gas, PanicOnDefault, Promise, PromiseError,
};
use omni_types::prover_args::WormholeVerifyProofArgs;
use omni_types::prover_result::{ProofKind, ProverResult};

mod byte_utils;
mod parsed_vaa;

pub const VERIFY_VAA_GAS: Gas = Gas::from_tgas(10);
pub const VERIFY_VAA_CALLBACK_GAS: Gas = Gas::from_tgas(5);

#[ext_contract(ext_prover)]
pub trait Prover {
    fn verify_vaa(&self, vaa: &str) -> u32;
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct WormholeOmniProverProxy {
    pub prover_account: AccountId,
}

fn validate_payload_proof_kind(proof_kind: ProofKind, payload: &[u8]) -> Result<u8, String> {
    let payload_kind = payload
        .first()
        .copied()
        .ok_or_else(|| "InvalidVAA".to_owned())?;

    if u8::from(proof_kind) != payload_kind {
        return Err("Invalid proof kind".to_owned());
    }

    Ok(payload_kind)
}

#[near_bindgen]
impl WormholeOmniProverProxy {
    #[init]
    #[private]
    #[must_use]
    pub const fn init(prover_account: AccountId) -> Self {
        Self { prover_account }
    }

    #[allow(clippy::needless_pass_by_value)]
    pub fn verify_proof(&self, #[serializer(borsh)] input: Vec<u8>) -> Promise {
        let args = WormholeVerifyProofArgs::try_from_slice(&input)
            .unwrap_or_else(|_| env::panic_str("ErrorOnArgsParsing"));

        env::log_str(&format!(
            "INFO: verify_proof requested: proof_kind={} vaa_hex_len={}",
            u8::from(args.proof_kind),
            args.vaa.len()
        ));

        ext_prover::ext(self.prover_account.clone())
            .with_static_gas(VERIFY_VAA_GAS)
            .verify_vaa(&args.vaa)
            .then(
                Self::ext(env::current_account_id())
                    .with_static_gas(VERIFY_VAA_CALLBACK_GAS)
                    .verify_vaa_callback(args.proof_kind, args.vaa),
            )
    }

    /// Verifies a VAA against the external Wormhole prover and converts it into `ProverResult`.
    ///
    /// Returns an error for invalid prover responses, malformed VAAs and proof-kind mismatches,
    /// while logging warnings with context to aid production troubleshooting.
    #[private]
    #[handle_result]
    #[result_serializer(borsh)]
    pub fn verify_vaa_callback(
        &mut self,
        proof_kind: ProofKind,
        vaa: String,
        #[callback_result] gov_idx: &Result<u32, PromiseError>,
    ) -> Result<ProverResult, String> {
        if let Err(err) = gov_idx {
            env::log_str(&format!(
                "WARN: verify_vaa_callback prover rejected VAA: proof_kind={} err={err:?}",
                u8::from(proof_kind),
            ));
            return Err("Proof is not valid!".to_owned());
        }

        let h = hex::decode(&vaa).map_err(|err| {
            env::log_str(&format!(
                "WARN: verify_vaa_callback invalid VAA hex: proof_kind={} vaa_hex_len={} err={err}",
                u8::from(proof_kind),
                vaa.len()
            ));
            "invalidVaa".to_owned()
        })?;

        if h.len() < parsed_vaa::ParsedVAA::HEADER_LEN {
            env::log_str(&format!(
                "WARN: verify_vaa_callback VAA too short: proof_kind={} bytes={}",
                u8::from(proof_kind),
                h.len()
            ));
            return Err("InvalidVAA".to_owned());
        }

        let parsed_vaa = parsed_vaa::ParsedVAA::parse(&h);
        let emitter_chain = parsed_vaa.emitter_chain;
        let sequence = parsed_vaa.sequence;

        let payload_kind = validate_payload_proof_kind(proof_kind, &parsed_vaa.payload).map_err(|err| {
            env::log_str(&format!(
                "WARN: verify_vaa_callback payload validation failed: proof_kind={} emitter_chain={} sequence={} err={err}",
                u8::from(proof_kind),
                emitter_chain,
                sequence
            ));
            err
        })?;

        let result = match proof_kind {
            ProofKind::InitTransfer => parsed_vaa.try_into().map(ProverResult::InitTransfer),
            ProofKind::FinTransfer => parsed_vaa.try_into().map(ProverResult::FinTransfer),
            ProofKind::DeployToken => parsed_vaa.try_into().map(ProverResult::DeployToken),
            ProofKind::LogMetadata => parsed_vaa.try_into().map(ProverResult::LogMetadata),
        };

        match &result {
            Ok(_) => env::log_str(&format!(
                "INFO: verify_vaa_callback accepted: proof_kind={} payload_kind={} emitter_chain={} sequence={}",
                u8::from(proof_kind),
                payload_kind,
                emitter_chain,
                sequence
            )),
            Err(err) => env::log_str(&format!(
                "WARN: verify_vaa_callback payload conversion failed: proof_kind={} emitter_chain={} sequence={} err={err}",
                u8::from(proof_kind),
                emitter_chain,
                sequence
            )),
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::validate_payload_proof_kind;
    use omni_types::prover_result::ProofKind;

    #[test]
    fn validate_payload_proof_kind_accepts_matching_kind() {
        let payload = [u8::from(ProofKind::DeployToken)];
        assert_eq!(
            validate_payload_proof_kind(ProofKind::DeployToken, &payload),
            Ok(payload[0])
        );
    }

    #[test]
    fn validate_payload_proof_kind_rejects_mismatched_kind() {
        let payload = [u8::from(ProofKind::FinTransfer)];
        assert_eq!(
            validate_payload_proof_kind(ProofKind::InitTransfer, &payload),
            Err("Invalid proof kind".to_owned())
        );
    }

    #[test]
    fn validate_payload_proof_kind_rejects_empty_payload() {
        assert_eq!(
            validate_payload_proof_kind(ProofKind::InitTransfer, &[]),
            Err("InvalidVAA".to_owned())
        );
    }
}
