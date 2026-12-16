//! A user can reach the same content through several shares: a vault share, folder shares, item shares,
//! each possibly received twice (direct and group invites). Two questions, two functions:
//! - `visible_share_ids`: which shares to list. One per target, minus the item and folder shares the vault share
//!   already covers with at least the same role. A folder share does not mask the item shares inside it.
//!   Takes only the shares, no folder tree.
//!   With `filter_hidden`, a hidden vault share hides its whole vault, a hidden folder or item share only its target.
//! - `best_share`: which share to act through on one vault, folder or item. The best role among the shares
//!   that reach it, then the widest. Hidden shares count. Takes the target's parent folders, called on demand.

use proton_pass_derive::ffi_type;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

#[ffi_type(only_web)]
#[derive(Debug, Clone)]
pub struct Share {
    pub share_id: String,
    pub vault_id: String,
    pub target_type: TargetType,
    pub target_id: String,
    pub role: String,
    pub permissions: u16,
    pub flags: u16,
    pub user_is_vault_owner: bool,
    pub is_group_share: bool,
    pub create_time: u32,
}

#[ffi_type(only_web)]
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub enum TargetType {
    Vault,
    Item,
    Folder,
}

const ROLE_MANAGER: &str = "1";
const ROLE_WRITE: &str = "2";
const ROLE_READ: &str = "3";

const FLAG_HIDDEN: u16 = 0x1;

fn role_priority(role: &str) -> u8 {
    match role {
        ROLE_MANAGER => 3,
        ROLE_WRITE => 2,
        ROLE_READ => 1,
        _ => 0,
    }
}

fn is_hidden(share: &Share) -> bool {
    (share.flags & FLAG_HIDDEN) == FLAG_HIDDEN
}

/// Between two shares of the same target, the higher rank wins. Fields compare in declaration order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ShareRank {
    /// A group share can carry the owner flag when only the vault id matches: only a direct share counts.
    is_vault_owner_share: bool,
    role: u8,
    is_direct_share: bool,
    /// The oldest share wins: a smaller create time ranks higher.
    older: Reverse<u32>,
}

fn rank(share: &Share) -> ShareRank {
    ShareRank {
        is_vault_owner_share: share.user_is_vault_owner && !share.is_group_share,
        role: role_priority(&share.role),
        is_direct_share: !share.is_group_share,
        older: Reverse(share.create_time),
    }
}

#[derive(Debug, Hash, Eq, PartialEq)]
struct ShareTriplet<'a> {
    vault_id: &'a str,
    target_type: &'a TargetType,
    target_id: &'a str,
}

/// The shares whose content the user sees: one per target, minus the item and folder shares the vault share
/// already covers with at least the same role. A folder share does not mask the item shares inside it.
pub fn visible_share_ids(shares: &[Share], filter_hidden: bool) -> Vec<&str> {
    // 1. A hidden vault share hides its whole vault.
    let hidden_vaults: HashSet<&str> = shares
        .iter()
        .filter(|share| filter_hidden && is_hidden(share) && share.target_type == TargetType::Vault)
        .map(|share| share.vault_id.as_str())
        .collect();

    // 2. Several shares can reach the same target (direct and group invites): keep the best ranked one.
    let mut best_per_triplet: HashMap<ShareTriplet, &Share> = HashMap::new();
    let mut hidden_targets: HashSet<ShareTriplet> = HashSet::new();

    for share in shares {
        if hidden_vaults.contains(share.vault_id.as_str()) {
            continue;
        }
        let key = ShareTriplet {
            vault_id: &share.vault_id,
            target_type: &share.target_type,
            target_id: &share.target_id,
        };
        if filter_hidden && is_hidden(share) {
            hidden_targets.insert(key);
            continue;
        }
        let best = best_per_triplet.entry(key).or_insert(share);
        if rank(share) > rank(best) {
            *best = share;
        }
    }

    // Any other hidden share hides its target only, whichever share of it ranks best.
    best_per_triplet.retain(|key, _| !hidden_targets.contains(key));

    // 3. The role of the user's vault share, per vault.
    let vault_roles: HashMap<&str, u8> = best_per_triplet
        .values()
        .filter(|share| share.target_type == TargetType::Vault)
        .map(|share| (share.vault_id.as_str(), role_priority(&share.role)))
        .collect();

    // 4. Drop the narrower shares the vault share already covers with at least the same role.
    best_per_triplet
        .into_values()
        .filter(|share| !is_masked_by_vault(share, &vault_roles))
        .map(|share| share.share_id.as_str())
        .collect()
}

/// A share narrower than its vault is masked when the user's vault share has at least the same role.
fn is_masked_by_vault(share: &Share, vault_roles: &HashMap<&str, u8>) -> bool {
    share.target_type != TargetType::Vault
        && vault_roles
            .get(share.vault_id.as_str())
            .is_some_and(|&vault_role| role_priority(&share.role) <= vault_role)
}

/// The share to act through on a target. The best role wins, then the widest share.
/// Hidden shares count: hiding a share does not remove its rights.
/// `parent_folder_ids`: the folders containing the target, innermost first, the target excluded.
/// Pass the longest chain known: a share on a folder above the cut is not found.
pub fn best_share(
    shares: &[Share],
    vault_id: &str,
    target_type: TargetType,
    target_id: &str,
    parent_folder_ids: &[String],
) -> Option<String> {
    shares
        .iter()
        // A share of another vault never reaches the target.
        .filter(|share| share.vault_id == vault_id)
        // Keep the shares that reach the target, with the depth of their target.
        .filter_map(|share| share_depth(share, &target_type, target_id, parent_folder_ids).map(|depth| (share, depth)))
        // Best role, then the widest share, then the usual tiebreak.
        .max_by_key(|(share, depth)| BestShareKey {
            role: role_priority(&share.role),
            wider: Reverse(*depth),
            rank: rank(share),
        })
        .map(|(share, _)| share.share_id.clone())
}

/// Between two shares reaching the same target, the higher key wins. Fields compare in declaration order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BestShareKey {
    role: u8,
    /// The widest share wins: a smaller depth ranks higher.
    wider: Reverse<usize>,
    rank: ShareRank,
}

/// How deep the share target sits, from the vault (0) down to the target itself. `None` when it does not reach it.
fn share_depth(
    share: &Share,
    target_type: &TargetType,
    target_id: &str,
    parent_folder_ids: &[String],
) -> Option<usize> {
    // The share of the target itself is the narrowest.
    if share.target_type == *target_type && share.target_id == target_id {
        return Some(usize::MAX);
    }
    match share.target_type {
        // The vault share is the widest.
        TargetType::Vault => Some(0),
        // A folder share reaches the target when its folder is in the chain.
        // The outermost folder is 1, the innermost the deepest.
        TargetType::Folder => parent_folder_ids
            .iter()
            .position(|id| *id == share.target_id)
            .map(|index| parent_folder_ids.len() - index),
        // An item share reaches only its own item, handled above.
        TargetType::Item => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ShareBuilder {
        share_id: String,
        vault_id: String,
        target_type: TargetType,
        target_id: String,
        role: String,
        permissions: u16,
        flags: u16,
        user_is_vault_owner: bool,
        is_group_share: bool,
        create_time: u32,
    }

    impl ShareBuilder {
        fn new() -> Self {
            Self {
                share_id: "share".to_owned(),
                vault_id: "v".to_owned(),
                target_type: TargetType::Vault,
                target_id: "1".to_owned(),
                role: ROLE_READ.to_string(),
                permissions: 0,
                flags: 0,
                create_time: 0,
                user_is_vault_owner: false,
                is_group_share: false,
            }
        }

        fn share_id(mut self, id: &str) -> Self {
            self.share_id = id.to_owned();
            self
        }

        fn vault_id(mut self, id: &str) -> Self {
            self.vault_id = id.to_owned();
            self
        }

        fn target_type(mut self, t: TargetType) -> Self {
            self.target_type = t;
            self
        }

        fn target_id(mut self, id: &str) -> Self {
            self.target_id = id.to_owned();
            self
        }

        fn role(mut self, r: &str) -> Self {
            self.role = r.to_owned();
            self
        }

        fn flags(mut self, f: u16) -> Self {
            self.flags = f;
            self
        }

        fn create_time(mut self, t: u32) -> Self {
            self.create_time = t;
            self
        }

        fn vault_owner(mut self) -> Self {
            self.user_is_vault_owner = true;
            self
        }

        fn group_share(mut self) -> Self {
            self.is_group_share = true;
            self
        }

        fn build(self) -> Share {
            Share {
                share_id: self.share_id,
                vault_id: self.vault_id,
                target_type: self.target_type,
                target_id: self.target_id,
                role: self.role,
                permissions: self.permissions,
                flags: self.flags,
                user_is_vault_owner: self.user_is_vault_owner,
                is_group_share: self.is_group_share,
                create_time: self.create_time,
            }
        }
    }

    fn share_builder() -> ShareBuilder {
        ShareBuilder::new()
    }

    fn assert_contains(out: &[&str], share_id: &str) {
        assert_eq!(1, out.iter().filter(|id| (**id).eq(share_id)).count());
    }

    #[test]
    fn test_empty_list() {
        let out = visible_share_ids(&[], false);
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn test_simple_return_for_all_types() {
        for target_type in [TargetType::Vault, TargetType::Item, TargetType::Folder] {
            let s = share_builder().target_type(target_type).build();
            let shares = [s];
            let out = visible_share_ids(&shares, false);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0], shares[0].share_id);
        }
    }

    #[test]
    fn test_disabled_filter_hidden_works() {
        // When filter_hidden is false, the hidden flag has no effect.
        // The manager share (hidden) wins over the read share (visible) on role priority.
        for target_type in [TargetType::Vault, TargetType::Item, TargetType::Folder] {
            let s_visible = share_builder()
                .share_id("sv")
                .target_type(target_type.clone())
                .role(ROLE_READ)
                .build();
            let s_hidden = share_builder()
                .share_id("sh")
                .target_type(target_type.clone())
                .role(ROLE_MANAGER)
                .flags(FLAG_HIDDEN)
                .build();
            let hidden_share_id = s_hidden.share_id.clone();
            let shares = [s_visible, s_hidden];
            let out = visible_share_ids(&shares, false);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0], hidden_share_id);
        }
    }

    #[test]
    fn test_hidden_matches_all_shares_for_vault() {
        // When a vault share is hidden, all shares in that vault are filtered out.
        let s_hidden = share_builder()
            .share_id("sh")
            .vault_id("v1")
            .target_type(TargetType::Vault)
            .role(ROLE_MANAGER)
            .flags(FLAG_HIDDEN)
            .build();
        let s_visible = share_builder()
            .share_id("sv")
            .vault_id("v1")
            .target_type(TargetType::Vault)
            .role(ROLE_READ)
            .build();
        let s_other = share_builder()
            .share_id("so")
            .vault_id("v2")
            .target_type(TargetType::Vault)
            .role(ROLE_READ)
            .build();
        let other_share_id = s_other.share_id.clone();
        let shares = [s_visible, s_hidden, s_other];
        let out = visible_share_ids(&shares, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], other_share_id);
    }

    #[test]
    fn test_hidden_matches_items_in_vault() {
        // A hidden vault share causes all items in that vault to be hidden too.
        let vault_hidden = share_builder()
            .share_id("sh")
            .vault_id("v1")
            .target_type(TargetType::Vault)
            .role(ROLE_MANAGER)
            .flags(FLAG_HIDDEN)
            .build();
        let item_in_hidden_vault = share_builder()
            .share_id("sv")
            .vault_id("v1")
            .target_type(TargetType::Item)
            .target_id("32")
            .role(ROLE_READ)
            .build();
        let item_in_other_vault = share_builder()
            .share_id("so")
            .vault_id("v2")
            .target_type(TargetType::Item)
            .role(ROLE_READ)
            .build();
        let other_share_id = item_in_other_vault.share_id.clone();
        let shares = [vault_hidden, item_in_hidden_vault, item_in_other_vault];
        let out = visible_share_ids(&shares, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], other_share_id);
    }

    #[test]
    fn test_hidden_folder_or_item_share_hides_only_its_target() {
        // Every share of the hidden target is filtered out, the vault and the other targets stay.
        for target_type in [TargetType::Folder, TargetType::Item] {
            let vault = share_builder()
                .share_id("vault_share")
                .target_type(TargetType::Vault)
                .target_id("v0")
                .role(ROLE_READ)
                .build();
            let hidden_target = share_builder()
                .share_id("hidden_target")
                .target_type(target_type.clone())
                .target_id("t0")
                .role(ROLE_WRITE)
                .flags(FLAG_HIDDEN)
                .build();
            let same_target_by_group = share_builder()
                .share_id("same_target_by_group")
                .target_type(target_type.clone())
                .target_id("t0")
                .role(ROLE_WRITE)
                .group_share()
                .build();
            let other_target = share_builder()
                .share_id("other_target")
                .target_type(target_type.clone())
                .target_id("t1")
                .role(ROLE_WRITE)
                .build();
            let shares = [vault, hidden_target, same_target_by_group, other_target];
            let out = visible_share_ids(&shares, true);
            assert_eq!(out.len(), 2);
            assert_contains(&out, "vault_share");
            assert_contains(&out, "other_target");
        }
    }

    #[test]
    fn test_shadow_target_with_worse_role() {
        // Only the highest-role share per (vault, target_type, target_id) is kept.
        for target_type in [TargetType::Vault, TargetType::Item, TargetType::Folder] {
            let role_tests = [
                (ROLE_MANAGER, ROLE_WRITE),
                (ROLE_MANAGER, ROLE_READ),
                (ROLE_WRITE, ROLE_READ),
            ];
            for (best_role, worse_role) in role_tests.iter() {
                let best_role_share = share_builder()
                    .share_id(&format!("a{:?}{}", target_type, worse_role))
                    .target_type(target_type.clone())
                    .role(best_role)
                    .build();
                let worse_role_share = share_builder()
                    .share_id(&format!("b{:?}{}", target_type, worse_role))
                    .target_type(target_type.clone())
                    .role(worse_role)
                    .build();
                let best_share_id = best_role_share.share_id.clone();
                let shares = [
                    worse_role_share.clone(),
                    best_role_share.clone(),
                    worse_role_share,
                    best_role_share,
                ];
                let out = visible_share_ids(&shares, false);
                assert_eq!(out.len(), 1);
                assert_eq!(out[0], best_share_id);
            }
        }
    }

    #[test]
    fn test_vault_masks_item_with_less_perms() {
        // An item share with equal or lower role than the vault share is hidden.
        let write_vault = share_builder()
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_WRITE)
            .build();
        let read_item = share_builder()
            .share_id("item_read")
            .target_type(TargetType::Item)
            .role(ROLE_READ)
            .build();
        let write_item = share_builder()
            .share_id("item_write")
            .target_type(TargetType::Item)
            .role(ROLE_WRITE)
            .build();
        let share_id_to_keep = write_vault.share_id.clone();
        let shares = [write_vault, write_item, read_item];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], share_id_to_keep);
    }

    #[test]
    fn test_vault_masks_item_with_more_perms() {
        // An item share with a higher role than the vault share is kept alongside the vault share.
        let read_vault = share_builder()
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_READ)
            .build();
        let read_item = share_builder()
            .share_id("item_read")
            .target_type(TargetType::Item)
            .role(ROLE_READ)
            .build();
        let write_item = share_builder()
            .share_id("item_write")
            .target_type(TargetType::Item)
            .role(ROLE_WRITE)
            .build();
        let vault_share_id = read_vault.share_id.clone();
        let item_share_id = write_item.share_id.clone();
        let shares = [read_vault, write_item, read_item];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 2);
        assert_contains(&out, &vault_share_id);
        assert_contains(&out, &item_share_id);
    }

    #[test]
    fn test_vault_masks_folder_with_less_perms() {
        // A folder share with equal or lower role than the vault share is hidden, like an item share.
        let write_vault = share_builder()
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_WRITE)
            .build();
        let write_folder = share_builder()
            .share_id("folder_write")
            .target_type(TargetType::Folder)
            .target_id("f0")
            .role(ROLE_WRITE)
            .build();
        let vault_share_id = write_vault.share_id.clone();
        let shares = [write_vault, write_folder];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vault_share_id);
    }

    #[test]
    fn test_vault_keeps_folder_with_more_perms() {
        // A folder share with a higher role than the vault share is kept alongside the vault share.
        let read_vault = share_builder()
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_READ)
            .build();
        let manager_folder = share_builder()
            .share_id("folder_manager")
            .target_type(TargetType::Folder)
            .target_id("f0")
            .role(ROLE_MANAGER)
            .build();
        let vault_share_id = read_vault.share_id.clone();
        let folder_share_id = manager_folder.share_id.clone();
        let shares = [read_vault, manager_folder];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 2);
        assert_contains(&out, &vault_share_id);
        assert_contains(&out, &folder_share_id);
    }

    #[test]
    fn test_folder_and_item_shares_do_not_dedupe_each_other() {
        // Shares only compete within the same target type, even when the target ids match.
        let folder = share_builder()
            .share_id("folder_read")
            .target_type(TargetType::Folder)
            .target_id("t0")
            .role(ROLE_READ)
            .build();
        let item = share_builder()
            .share_id("item_manager")
            .target_type(TargetType::Item)
            .target_id("t0")
            .role(ROLE_MANAGER)
            .build();
        let folder_share_id = folder.share_id.clone();
        let item_share_id = item.share_id.clone();
        let shares = [folder, item];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 2);
        assert_contains(&out, &folder_share_id);
        assert_contains(&out, &item_share_id);
    }

    #[test]
    fn test_keep_items_in_other_vault() {
        // An item share in a different vault from any vault share is always kept.
        let vault = share_builder()
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .build();
        let item = share_builder()
            .share_id("item_read")
            .vault_id("v1")
            .target_type(TargetType::Item)
            .role(ROLE_READ)
            .build();
        let vault_share_id = vault.share_id.clone();
        let item_share_id = item.share_id.clone();
        let shares = [vault, item];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 2);
        assert_contains(&out, &vault_share_id);
        assert_contains(&out, &item_share_id);
    }

    #[test]
    fn test_mixed_vault_and_item_shares_are_kept_if_item_has_more_perms() {
        // vault_0_admin supersedes vault_0_write (same triplet, higher role).
        // item in v1 has no parent vault share, so it is kept.
        // item_2_write in v2 has same role as vault_2_write, so it is masked.
        let vault_0_admin = share_builder()
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .build();
        let vault_0_write = share_builder() // Superseded by vault_0_admin
            .share_id("vault_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_WRITE)
            .build();
        let item = share_builder() // Item in vault 1 that we don't have a vault share for
            .share_id("item_read")
            .vault_id("v1")
            .target_type(TargetType::Item)
            .role(ROLE_READ)
            .build();
        let vault_2_write = share_builder() // Only one share for this vault
            .share_id("vault_2_share")
            .vault_id("v2")
            .target_type(TargetType::Vault)
            .target_id("v2")
            .role(ROLE_WRITE)
            .build();
        let item_2_write = share_builder() // Same role as vault_2_write, so masked
            .share_id("item_2_write")
            .vault_id("v2")
            .target_type(TargetType::Item)
            .target_id("2")
            .role(ROLE_WRITE)
            .build();
        let shares_to_keep = [
            vault_0_admin.share_id.clone(),
            item.share_id.clone(),
            vault_2_write.share_id.clone(),
        ];
        let shares = [vault_2_write, vault_0_write, vault_0_admin, item, item_2_write];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), shares_to_keep.len());
        assert!(shares_to_keep.iter().all(|s| out.contains(&s.as_str())));
    }

    #[test]
    fn test_give_prio_to_vault_owner() {
        // The owner's share is kept even when another share has a higher role.
        let non_owner = share_builder()
            .share_id("non_owner_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .build();
        let owner = share_builder()
            .share_id("owner_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_READ)
            .vault_owner()
            .build();
        let owner_share_id = owner.share_id.clone();
        let shares = [non_owner, owner];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], owner_share_id);
    }

    #[test]
    fn test_give_prio_to_non_group_shares() {
        // Among equal-role shares, the non-group share is preferred over group shares.
        let group_share_1 = share_builder()
            .share_id("group_share_1")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .group_share()
            .build();
        let non_group_share = share_builder()
            .share_id("non_group_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .build();
        let group_share_2 = share_builder()
            .share_id("group_share_2")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .group_share()
            .build();
        let non_group_share_id = non_group_share.share_id.clone();
        let shares = [group_share_1, non_group_share, group_share_2];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], non_group_share_id);
    }

    #[test]
    fn test_give_prio_to_older_shares() {
        // Among equal-role non-group shares, the older one (smaller create_time) wins.
        let newer = share_builder().share_id("newer").create_time(2).build();
        let older = share_builder().share_id("older").create_time(1).build();
        let older_share_id = older.share_id.clone();
        let shares = [newer, older];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], older_share_id);
    }

    #[test]
    fn test_give_prio_to_older_group_shares() {
        // Among equal-role group shares, the older one (smaller create_time) wins.
        let newer = share_builder().share_id("newer").create_time(2).group_share().build();
        let older = share_builder().share_id("older").create_time(1).group_share().build();
        let older_share_id = older.share_id.clone();
        let shares = [newer, older];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], older_share_id);
    }

    #[test]
    fn test_non_group_beats_group_regardless_of_age() {
        // Non-group share wins over group share even if the group share is older.
        let older_group = share_builder()
            .share_id("older_group")
            .role(ROLE_MANAGER)
            .create_time(1)
            .group_share()
            .build();
        let newer_non_group = share_builder()
            .share_id("newer_non_group")
            .role(ROLE_MANAGER)
            .create_time(2)
            .build();
        let non_group_id = newer_non_group.share_id.clone();
        let shares = [older_group, newer_non_group];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], non_group_id);
    }

    #[test]
    fn test_vault_owner_group_share_does_not_get_vault_owner_priority() {
        // A group share with user_is_vault_owner=true should NOT receive vault-owner priority.
        // The `!is_group_share` guard means it falls through to normal role/age/group tiebreaks.
        let group_owner = share_builder()
            .share_id("group_owner")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .vault_owner()
            .group_share()
            .build();
        let non_group = share_builder()
            .share_id("non_group")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .build();
        let non_group_id = non_group.share_id.clone();
        let shares = [group_owner, non_group];
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], non_group_id);
    }

    #[test]
    fn test_existing_vault_owner_is_not_overridden_by_non_owner() {
        // When the existing entry is already a non-group vault-owner share,
        // a later non-owner share with a higher role should not displace it.
        let owner = share_builder()
            .share_id("owner_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_READ)
            .vault_owner()
            .build();
        let non_owner = share_builder()
            .share_id("non_owner_share")
            .target_type(TargetType::Vault)
            .target_id("v0")
            .role(ROLE_MANAGER)
            .build();
        let owner_share_id = owner.share_id.clone();
        let shares = [owner, non_owner]; // owner processed first, becomes existing
        let out = visible_share_ids(&shares, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], owner_share_id);
    }

    #[test]
    fn test_best_share_prefers_the_higher_role() {
        let read_vault = share_builder().share_id("vault_share").role(ROLE_READ).build();
        let write_item = share_builder()
            .share_id("item_share")
            .target_type(TargetType::Item)
            .target_id("i0")
            .role(ROLE_WRITE)
            .build();
        let shares = [read_vault, write_item];
        assert_eq!(
            best_share(&shares, "v", TargetType::Item, "i0", &[]).as_deref(),
            Some("item_share")
        );

        let write_vault = share_builder().share_id("vault_share").role(ROLE_WRITE).build();
        let read_item = share_builder()
            .share_id("item_share")
            .target_type(TargetType::Item)
            .target_id("i0")
            .role(ROLE_READ)
            .build();
        let shares = [write_vault, read_item];
        assert_eq!(
            best_share(&shares, "v", TargetType::Item, "i0", &[]).as_deref(),
            Some("vault_share")
        );
    }

    #[test]
    fn test_best_share_keeps_hidden_shares() {
        let hidden_manager_vault = share_builder()
            .share_id("vault_share")
            .role(ROLE_MANAGER)
            .flags(FLAG_HIDDEN)
            .build();
        let read_folder = share_builder()
            .share_id("folder_share")
            .target_type(TargetType::Folder)
            .target_id("f0")
            .role(ROLE_READ)
            .build();
        let shares = [hidden_manager_vault, read_folder];
        assert_eq!(
            best_share(&shares, "v", TargetType::Folder, "f0", &[]).as_deref(),
            Some("vault_share")
        );
    }

    #[test]
    fn test_best_share_ignores_shares_that_do_not_reach_the_target() {
        let read_vault = share_builder().share_id("vault_share").role(ROLE_READ).build();
        let other_vault = share_builder()
            .share_id("other_vault")
            .vault_id("v1")
            .role(ROLE_MANAGER)
            .build();
        let other_folder = share_builder()
            .share_id("other_folder")
            .target_type(TargetType::Folder)
            .target_id("f1")
            .role(ROLE_MANAGER)
            .build();
        // An item can have the same id as a folder in the same vault.
        let item_with_folder_id = share_builder()
            .share_id("item_share")
            .target_type(TargetType::Item)
            .target_id("f0")
            .role(ROLE_MANAGER)
            .build();
        let shares = [read_vault, other_vault, other_folder, item_with_folder_id];
        assert_eq!(
            best_share(&shares, "v", TargetType::Folder, "f0", &[]).as_deref(),
            Some("vault_share")
        );
    }

    #[test]
    fn test_best_share_is_none_when_no_share_reaches_the_target() {
        let other_vault = share_builder().vault_id("v1").role(ROLE_MANAGER).build();
        let other_item = share_builder()
            .target_type(TargetType::Item)
            .target_id("i1")
            .role(ROLE_MANAGER)
            .build();
        let shares = [other_vault, other_item];
        assert_eq!(best_share(&shares, "v", TargetType::Item, "i0", &[]), None);
    }

    #[test]
    fn test_best_share_includes_folder_shares_on_the_parent_chain() {
        // Item i0 sits in folder f1, itself in folder f0.
        let parent_folder_ids = ["f1".to_owned(), "f0".to_owned()];
        let read_vault = share_builder().share_id("vault_share").role(ROLE_READ).build();
        let write_outer_folder = share_builder()
            .share_id("outer_folder")
            .target_type(TargetType::Folder)
            .target_id("f0")
            .role(ROLE_WRITE)
            .build();
        let manager_unrelated_folder = share_builder()
            .share_id("unrelated_folder")
            .target_type(TargetType::Folder)
            .target_id("f2")
            .role(ROLE_MANAGER)
            .build();
        let shares = [read_vault, write_outer_folder, manager_unrelated_folder];
        assert_eq!(
            best_share(&shares, "v", TargetType::Item, "i0", &parent_folder_ids).as_deref(),
            Some("outer_folder")
        );
        assert_eq!(
            best_share(&shares, "v", TargetType::Folder, "f1", &parent_folder_ids[1..]).as_deref(),
            Some("outer_folder")
        );
    }

    #[test]
    fn test_best_share_prefers_the_wider_share_on_equal_role() {
        // Item i0 sits in folder f1, itself in folder f0. Wider shares come first, so the input order cannot decide.
        let parent_folder_ids = ["f1".to_owned(), "f0".to_owned()];
        let vault = share_builder().share_id("vault_share").role(ROLE_WRITE).build();
        let outer_folder = share_builder()
            .share_id("outer_folder")
            .target_type(TargetType::Folder)
            .target_id("f0")
            .role(ROLE_WRITE)
            .build();
        let inner_folder = share_builder()
            .share_id("inner_folder")
            .target_type(TargetType::Folder)
            .target_id("f1")
            .role(ROLE_WRITE)
            .build();
        let item = share_builder()
            .share_id("item_share")
            .target_type(TargetType::Item)
            .target_id("i0")
            .role(ROLE_WRITE)
            .build();
        let shares = [vault, outer_folder, inner_folder, item];
        let best = |shares: &[Share]| best_share(shares, "v", TargetType::Item, "i0", &parent_folder_ids);
        assert_eq!(best(&shares).as_deref(), Some("vault_share"));
        assert_eq!(best(&shares[1..]).as_deref(), Some("outer_folder"));
        assert_eq!(best(&shares[2..]).as_deref(), Some("inner_folder"));
        assert_eq!(best(&shares[3..]).as_deref(), Some("item_share"));
    }
}
