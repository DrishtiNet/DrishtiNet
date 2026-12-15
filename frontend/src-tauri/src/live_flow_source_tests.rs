//! [INPUT]: Uses synthetic metadata, interface snapshots, and libpcap's offline compiler.
//! [OUTPUT]: Verifies source scope, filter admission, error mapping, bounds and coverage.
//! [POS]: Exercises the native live-flow source without opening a capture interface.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use super::*;
use crate::{capture_flow_metadata::FlowProtocol, monitor_state::MonitorState};

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

fn scope() -> LiveFlowScope {
    let mut monitor = MonitorState::new(true);
    let pending = monitor.begin_start().unwrap();
    LiveFlowScope {
        engine_generation: 2,
        session: monitor.start(pending, "fixture".into(), [0; 4]).unwrap(),
        interface_index: 7,
    }
}

#[test]
fn rejects_stale_scope_and_interface_or_address_mismatches() {
    let scope = scope();
    let approved = [LOCAL.into()].into();
    assert_eq!(validate_approval(scope, "en0", &approved), Ok(()));
    assert_eq!(
        validate_approval(scope, "en0", &[Ipv4Addr::LOCALHOST.into()].into()),
        Err(LiveFlowSourceError::InvalidScope)
    );
    let mut interface = InterfaceSnapshot {
        index: scope.interface_index,
        flags: REQUIRED_FLAGS,
        link_type: IFT_ETHER,
        link_address: [2, 0, 0, 0, 0, 1],
        addresses: approved.clone(),
    };
    assert_eq!(validate_interface(scope, &approved, &interface), Ok(()));
    assert_eq!(
        validate_interface(scope, &[REMOTE.into()].into(), &interface),
        Err(LiveFlowSourceError::InvalidScope)
    );
    interface.index += 1;
    assert_eq!(
        validate_interface(scope, &approved, &interface),
        Err(LiveFlowSourceError::InvalidScope)
    );
    interface.index = scope.interface_index;
    interface.flags |= LOOPBACK_FLAG;
    assert_eq!(
        validate_interface(scope, &approved, &interface),
        Err(LiveFlowSourceError::UnsupportedInterface)
    );
    let mut source = MacosLiveFlowSource {
        scope,
        interface_name: CString::new("unused-fixture").unwrap(),
        interface,
        approved_addresses: approved,
        handle: None,
        drops: DropCounts::default(),
    };
    let stale = LiveFlowScope {
        engine_generation: 1,
        ..scope
    };
    assert!(matches!(
        source.read(Some(stale)),
        Err(LiveFlowSourceError::StaleScope)
    ));
    assert!(matches!(
        source.read(None),
        Err(LiveFlowSourceError::StaleScope)
    ));
}

#[test]
fn maps_permission_and_device_errors() {
    assert_eq!(
        activation_error(pcap::ERROR_PERM_DENIED, None),
        LiveFlowSourceError::PermissionDenied
    );
    assert_eq!(
        activation_error(-1, Some(libc::EPERM)),
        LiveFlowSourceError::PermissionDenied
    );
    assert_eq!(
        os_error(Some(libc::EACCES), LiveFlowSourceError::FilterUnavailable),
        LiveFlowSourceError::PermissionDenied
    );
    assert_eq!(
        activation_error(pcap::ERROR_NO_SUCH_DEVICE, None),
        LiveFlowSourceError::InterfaceChanged
    );
}

#[test]
fn system_pcap_compiles_a_filter_and_excludes_other_addresses() {
    // SAFETY: An offline compiler handle has no interface or capture descriptor.
    let raw = unsafe { pcap::pcap_open_dead(pcap::DLT_EN10MB, SNAPSHOT_BYTES as libc::c_int) };
    let handle = PcapHandle(NonNull::new(raw).expect("offline pcap handle"));
    let expression = filter_expression(&[LOCAL.into(), "2001:db8::1".parse().unwrap()].into());
    let mut program = pcap::BpfProgram {
        len: 0,
        instructions: ptr::null_mut(),
    };
    // SAFETY: All inputs stay live throughout filter compilation and evaluation.
    unsafe {
        assert_eq!(
            pcap::pcap_compile(
                handle.0.as_ptr(),
                &mut program,
                expression.as_ptr(),
                1,
                pcap::NETMASK_UNKNOWN
            ),
            0,
        );
        let mut frame = [0; 42];
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&28_u16.to_be_bytes());
        frame[23] = 17;
        frame[26..30].copy_from_slice(&LOCAL.octets());
        frame[30..34].copy_from_slice(&REMOTE.octets());
        let header = pcap::PacketHeader::fixture(frame.len() as u32);
        let approved = pcap::pcap_offline_filter(&program, &header, frame.as_ptr());
        frame[26..30].copy_from_slice(&[192, 0, 2, 9]);
        let unrelated = pcap::pcap_offline_filter(&program, &header, frame.as_ptr());
        pcap::pcap_freecode(&mut program);
        assert_ne!(approved, 0);
        assert_eq!(unrelated, 0);
    }
}

#[test]
fn bounds_reads_by_frames_even_without_samples() {
    let mut calls = 0;
    let batch = collect_batch(|| {
        calls += 1;
        Ok(Some(FrameObservation {
            sample: None,
            truncated: false,
            decode_loss: false,
        }))
    })
    .unwrap();
    assert_eq!(calls, MAX_FRAMES_PER_READ);
    let report = batch.finish(false);
    assert!(report.read_limit_reached);
    assert!(report.samples.is_empty());

    let mut calls = 0;
    let drained = collect_batch(|| {
        calls += 1;
        Ok(None)
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert!(!drained.finish(false).read_limit_reached);
}

#[test]
fn reports_drop_changes_and_truncation_with_metadata() {
    let mut drops = DropCounts::default();
    let current = DropCounts {
        capture: 3,
        interface: 1,
    };
    assert!(drops.update(current));
    assert!(!drops.update(current));
    assert!(drops.update(DropCounts {
        capture: 3,
        interface: 2
    }));
    assert!(drops.update(DropCounts {
        capture: 0,
        interface: 2
    }));

    let mut prefix = [0; 42];
    prefix[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
    prefix[14] = 0x45;
    prefix[16..18].copy_from_slice(&36_u16.to_be_bytes());
    prefix[23] = 17;
    prefix[26..30].copy_from_slice(&LOCAL.octets());
    prefix[30..34].copy_from_slice(&REMOTE.octets());
    prefix[34..36].copy_from_slice(&11_u16.to_be_bytes());
    prefix[36..38].copy_from_slice(&12_u16.to_be_bytes());
    prefix[38..40].copy_from_slice(&16_u16.to_be_bytes());

    let scope = scope();
    let approved = [LOCAL.into()].into();
    let frame = decode_frame(scope, &approved, 123, 50, &prefix);
    let mut frame = Some(frame);
    let report = collect_batch(|| Ok(frame.take())).unwrap().finish(true);
    assert_eq!(
        report.evidence,
        LiveFlowSourceEvidence::Observed {
            source_drops: true,
            truncated: true
        }
    );
    let sample = &report.samples[0];
    assert_eq!(sample.scope, scope);
    assert_eq!(sample.timestamp_ms, 123);
    assert_eq!(sample.protocol, FlowProtocol::Udp);
    assert_eq!(sample.observed_bytes, 42);
    assert_eq!(sample.source.port, 11);
    assert_eq!(sample.destination.port, 12);

    let both_local = [LOCAL.into(), REMOTE.into()].into();
    assert!(decode_frame(scope, &both_local, 123, 50, &prefix)
        .sample
        .is_none());

    let mut undecodable = Some(decode_frame(scope, &approved, 123, 14, &[0; 14]));
    let report = collect_batch(|| Ok(undecodable.take()))
        .unwrap()
        .finish(false);
    assert_eq!(
        report.evidence,
        LiveFlowSourceEvidence::Observed {
            source_drops: true,
            truncated: false
        }
    );
    assert!(report.samples.is_empty());
}
