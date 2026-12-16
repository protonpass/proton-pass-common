import {describe, expect, test} from "bun:test";

import {get_best_share, get_visible_shares} from "./pkg/worker";

describe("ProtonPassWeb WASM - Share", () => {
    test("Should return single share", () => {
        const shares = [
            {
                share_id: "share1",
                vault_id: "vault1",
                target_type: "Vault",
                target_id: "vault1",
                role: "1", // Admin
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
        ];

        const result = get_visible_shares(shares, false);
        expect(result).toHaveLength(1);
        expect(result[0]).toEqual("share1");
    });

    test("Should deduplicate shares with same target, keeping best role", () => {
        const shares = [
            {
                share_id: "share_read",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item1",
                role: "3", // Read
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "share_write",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item1",
                role: "2", // Write
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "share_admin",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item1",
                role: "1", // Admin
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
        ];

        const result = get_visible_shares(shares, false);
        expect(result).toHaveLength(1);
        expect(result[0]).toEqual("share_admin");
    });

    test("Should hide item shares when vault share has better or equal role", () => {
        const shares = [
            {
                share_id: "vault_write",
                vault_id: "vault1",
                target_type: "Vault",
                target_id: "vault1",
                role: "2", // Write
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "item_read",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item1",
                role: "3", // Read
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "item_write",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item2",
                role: "2", // Write
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
        ];

        const result = get_visible_shares(shares);
        expect(result).toHaveLength(1);
        expect(result[0]).toEqual("vault_write");
    });

    test("Should keep item shares when they have better role than vault", () => {
        const shares = [
            {
                share_id: "vault_read",
                vault_id: "vault1",
                target_type: "Vault",
                target_id: "vault1",
                role: "3", // Read
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "item_write",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item1",
                role: "2", // Write
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "item_admin",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item2",
                role: "1", // Admin
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
        ];

        const result = get_visible_shares(shares, false);
        expect(result).toHaveLength(3);
        expect(result).toContain("vault_read");
        expect(result).toContain("item_write");
        expect(result).toContain("item_admin");
    });

    test("Should keep items from different vaults", () => {
        const shares = [
            {
                share_id: "vault1_admin",
                vault_id: "vault1",
                target_type: "Vault",
                target_id: "vault1",
                role: "1", // Admin
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            {
                share_id: "vault2_item_read",
                vault_id: "vault2",
                target_type: "Item",
                target_id: "item1",
                role: "3", // Read
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
        ];

        const result = get_visible_shares(shares, false);
        expect(result).toHaveLength(2);
        expect(result).toContain("vault1_admin");
        expect(result).toContain("vault2_item_read");
    });

    test("Should handle complex scenario with multiple vaults and items", () => {
        const shares = [
            // Vault 1: Admin access
            {
                share_id: "v1_admin",
                vault_id: "vault1",
                target_type: "Vault",
                target_id: "vault1",
                role: "1",
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            // Vault 1: Item with read (should be hidden by vault admin)
            {
                share_id: "v1_item_read",
                vault_id: "vault1",
                target_type: "Item",
                target_id: "item1",
                role: "3",
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            // Vault 2: Read access
            {
                share_id: "v2_read",
                vault_id: "vault2",
                target_type: "Vault",
                target_id: "vault2",
                role: "3",
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            // Vault 2: Item with write (should be kept as it's better than vault read)
            {
                share_id: "v2_item_write",
                vault_id: "vault2",
                target_type: "Item",
                target_id: "item2",
                role: "2",
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
            // Vault 3: No vault share, only item
            {
                share_id: "v3_item_admin",
                vault_id: "vault3",
                target_type: "Item",
                target_id: "item3",
                role: "1",
                permissions: 0,
                flags: 0,
                user_is_vault_owner: false,
                is_group_share: false,
                create_time: 0,
            },
        ];

        const result = get_visible_shares(shares, false);
        expect(result).toHaveLength(4);
        expect(result).toContain("v1_admin");
        expect(result).toContain("v2_read");
        expect(result).toContain("v2_item_write");
        expect(result).toContain("v3_item_admin");
        expect(result).not.toContain("v1_item_read");
    });

    test("Should accept folder shares and mask them under a vault share with the same role", () => {
        const share = (share_id: string, target_type: "Vault" | "Folder", target_id: string, vault_id: string, role: string) => ({
            share_id,
            vault_id,
            target_type,
            target_id,
            role,
            permissions: 0,
            flags: 0,
            user_is_vault_owner: false,
            is_group_share: false,
            create_time: 0,
        });

        const shares = [
            share("v1_write", "Vault", "vault1", "vault1", "2"),
            share("v1_folder_write", "Folder", "folder1", "vault1", "2"),
            share("v2_folder_read", "Folder", "folder2", "vault2", "3"),
        ];

        const result = get_visible_shares(shares, false);
        expect(result).toHaveLength(2);
        expect(result).toContain("v1_write");
        expect(result).toContain("v2_folder_read");
    });

    test("Should hide only the folder of a hidden folder share", () => {
        const share = (share_id: string, target_type: "Vault" | "Folder", target_id: string, role: string, flags: number) => ({
            share_id,
            vault_id: "vault1",
            target_type,
            target_id,
            role,
            permissions: 0,
            flags,
            user_is_vault_owner: false,
            is_group_share: false,
            create_time: 0,
        });

        const shares = [
            share("v1_read", "Vault", "vault1", "3", 0),
            share("folder1_hidden", "Folder", "folder1", "2", 1),
            share("folder2", "Folder", "folder2", "2", 0),
        ];

        const result = get_visible_shares(shares, true);
        expect(result).toHaveLength(2);
        expect(result).toContain("v1_read");
        expect(result).toContain("folder2");
    });

    test("Should pick the best share to act on an item", () => {
        const share = (share_id: string, target_type: "Vault" | "Folder" | "Item", target_id: string, role: string) => ({
            share_id,
            vault_id: "vault1",
            target_type,
            target_id,
            role,
            permissions: 0,
            flags: 0,
            user_is_vault_owner: false,
            is_group_share: false,
            create_time: 0,
        });

        // item1 sits in folder2, itself in folder1.
        const shares = [
            share("v1_read", "Vault", "vault1", "3"),
            share("folder1_write", "Folder", "folder1", "2"),
            share("folder2_write", "Folder", "folder2", "2"),
            share("item1_read", "Item", "item1", "3"),
        ];

        expect(get_best_share(shares, "vault1", "Item", "item1", ["folder2", "folder1"])).toEqual("folder1_write");
        expect(get_best_share(shares, "vault1", "Item", "item1", [])).toEqual("v1_read");
        expect(get_best_share(shares, "vault2", "Item", "item1", [])).toBeUndefined();
    });
});
