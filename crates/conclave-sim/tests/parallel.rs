#![allow(clippy::unwrap_used)]
use conclave_sim::parallel::*;

#[test]
fn reordered_distinct_threshold_and_competing_submissions() {
    for (m, n) in [(2, 3), (3, 5)] {
        let vault = Simulation::new([1; 32], m, n).unwrap();
        let mut a = vault.round(1, 0).unwrap();
        let mut b = vault.round(1, 0).unwrap();
        let shares: Vec<_> = (0..m)
            .map(|i| vault.approved_share(i, 1, 0).unwrap())
            .collect();
        for s in shares.iter().rev() {
            assert!(!vault.submit(&a));
            assert!(a.receive(s));
            assert!(!a.receive(s));
        }
        for s in &shares {
            assert!(b.receive(s));
        }
        std::thread::scope(|scope| {
            let first = scope.spawn(|| vault.submit(&a));
            let second = scope.spawn(|| vault.submit(&b));
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });
        assert!(!vault.submit(&a));
    }
}
#[test]
fn rejects_stale_and_conflicting_shares() {
    let v = Simulation::new([1; 32], 2, 3).unwrap();
    let other = Simulation::new([2; 32], 2, 3).unwrap();
    let s = v.approved_share(0, 1, 0).unwrap();
    assert!(!other.round(1, 0).unwrap().receive(&s));
    assert!(!v.round(2, 0).unwrap().receive(&s));
    assert!(!v.round(1, 1).unwrap().receive(&s));
    assert!(v.approved_share(0, 1, 0).is_err());
    assert!(v.approved_share(0, 1, 1).is_err());
    assert!(v.approved_share(3, 1, 0).is_err());
    assert!(v.approved_share(0, 2, 0).is_ok());
}
#[test]
fn requires_verified_and_approved_transfer() {
    let v = Simulation::new([1; 32], 2, 3).unwrap();
    assert!(v.share(0, 1, 0).is_err());
    let mut summary = v.summary();
    summary.fee += 1;
    assert!(v.verify(0, 1, 0, &summary).is_err());
    assert!(v.approve(0, 1, 0).is_err());
    v.verify(0, 1, 0, &v.summary()).unwrap();
    assert!(v.share(0, 1, 0).is_err());
    v.approve(0, 1, 0).unwrap();
    assert!(v.share(0, 1, 0).is_ok());
}

#[test]
fn disjoint_quorums_cannot_double_submit() {
    let v = Simulation::new([1; 32], 2, 4).unwrap();
    let mut a = v.round(1, 0).unwrap();
    let mut b = v.round(1, 1).unwrap();
    for i in 0..2 {
        assert!(a.receive(&v.approved_share(i, 1, 0).unwrap()));
        assert!(b.receive(&v.approved_share(i + 2, 1, 1).unwrap()));
    }
    assert!(v.submit(&a));
    assert!(!v.submit(&b));
}

#[test]
fn collector_rejects_wrong_vault_and_noneligible_member() {
    use conclave_core::{
        parallel::{Collector, Context},
        types::MemberIndex,
    };
    let context = Context {
        vault: [1; 32],
        epoch: 1,
        proposal: [2; 32],
    };
    let mut collector = Collector::new(context, [MemberIndex(0), MemberIndex(2)].into(), 2);
    let wrong_vault = Context {
        vault: [3; 32],
        ..context
    };
    assert!(!collector.receive(wrong_vault, MemberIndex(0)));
    assert!(collector.receive(context, MemberIndex(0)));
    assert!(!collector.receive(context, MemberIndex(1)));
    assert!(collector.aggregate().is_none());
}
