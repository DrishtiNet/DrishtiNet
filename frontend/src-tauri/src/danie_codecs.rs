//! Linked DANIE codecs. They do not enroll a peer, open a BPF device, or grant capture.

pub(crate) const DANIE_QR_VERSION: u8 = danie_pairing::QR_VERSION;
pub(crate) const DANIE_COUNTER_LIMIT: usize = danie_counter::MAX_REPORT_BYTES;
pub(crate) const DANIE_FLOW_BPF: &str = danie_flow::BPF_QUALIFICATION;
pub(crate) const QR_GRANTS_PACKET_CAPTURE: bool = false;

#[cfg(test)]
mod tests {
    #[test]
    fn linked_codecs_do_not_authorize_capture() {
        assert_eq!(super::DANIE_QR_VERSION, 1);
        assert_eq!(super::DANIE_COUNTER_LIMIT, 1024);
        assert_eq!(super::DANIE_FLOW_BPF, "BLOCKED");
        assert!(!super::QR_GRANTS_PACKET_CAPTURE);
    }
}
