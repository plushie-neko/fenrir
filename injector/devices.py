from cert_bypass import CertBypass
from device import Device
from stage import PayloadStage, PatchStage
from patch_utils import MatchMode


DEVICES = [
    Device(
        'Pacman',
        'Nothing Phone 2a',
        {
            # Ideally, we'd make room in the 'lk' partition for the payload, but for the sake
            # of this demonstration, we take advantage of the fact that the BSP for this phone     
            # includes a lot of eMMC-related code that isn’t actually used, since this device 
            # uses UFS instead.                                                               
            #                                                                                 
            # Technically, these stages are not required by the exploit. They simply show    
            # that we can execute arbitrary code within the LK image, which is way cooler    
            # than just applying patches.                                                    
            #                                                                                 
            # The first address is the virtual base address where the stage payload is       
            # injected. The second address is the address of the `bl` call that we override  
            # to jump to the payload instead (called pivot by me, which is probably wrong).
            #'stage1': PayloadStage(
            #    'stage1',
            #    0xFFFF000050F6F0A8,  # emmc_init()
            #    0xFFFF000050F05DA4,  # platform_init()
            #    description='Pre-platform initialization stage',
            #),
            #'stage2': PayloadStage(
            #    'stage2',
            #    0xFFFF000050F6AE98, # msdc_tune_cmdrsp()
            #    0xFFFF000050F0E088, # bl notify_enter_fastboot()
            #    description='Pre-fastboot initialization stage',
            #),
            #'stage3': PayloadStage(
            #    'stage3',
            #    0xFFFF000050F6C168, # msdc_config_bus()
            #    0xFFFF000050F0E0A4, # bl dprintf("%s:%d: Notify boot linux.\n")
            #    description='Linux initialization stage',
            #),

            # This is what makes it possible for this exploit to work. Long
            # story short, an LK image has various partitions inside it,
            # which each have a specific purpose and get loaded at a specific
            # address. The order matters, and each partition verifies the next
            # one before loading it.
            #
            # From my analysis, the boot chain of this device is as follows:
            # 1. BootROM (SoC)
            # 2. Preloader
            # 3. bl2_ext (LK)
            # 4. TEE
            # 5. GenieZone (GZ)
            # 6. lk or aee (LK)
            # 7. Linux kernel (boot)
            # 8. ...
            #
            # BootROM is the first stage and is not modifiable (it's masked ROM) and
            # it ALWAYS verifies and loads the Preloader against the fused root key. 
            # Then, under normal circumstances, the Preloader verifies and loads bl2_ext, 
            # which is the first partition of 'lk' to get verified and loaded. Then
            # bl2_ext takes control of the boot process and verifies and loads
            # the next partitions: TEE, GZ, LK, and so on.
            #
            # HOWEVER, this is not the case when seccfg is unlocked. When this
            # happens, the Preloader DOES NOT verify bl2_ext even though bl2_ext
            # itself still verifies the subsequent partitions. This means that one
            # can arbitrarily modify bl2_ext so it does not verify the next
            # partitions, which would lead to a full takeover of the secure boot chain.
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                # This is because every partition inside the LK image has its own function
                # that is called to verify the next partition. We take advantage of the fact
                # that the signature of the function is always the same, so we can apply the
                # patch to all of them at once.
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),

            # Since at this point we have full control over the boot chain, we can
            # easily patch the lk partition, which is the one that takes care of
            # setting up the boot state of the device, which is then used by Android
            # to determine whether the device is locked or unlocked.
            #
            # The goal here is to spoof the boot state to always be set to green and
            # thus trick TEE and Android into thinking that the device hasn't been
            # tampered with so we can pass STRONG, DEVICE and BASIC Play Store Integrity
            # checks.
            #
            # Most likely the first two patches are not needed, but it's better to be safe
            # than sorry.
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 03 00 90 00 21 01 b9 c0 03 5f d6',
                replacement='c8 03 00 90 1f 21 01 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='a9 74 01 94 20 01 00 36',
                replacement='a9 74 01 94 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
        },
    ),
    Device(
        'PacmanPro',
        'Nothing Phone 2a Plus',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 03 00 b0 00 21 01 b9 c0 03 5f d6',
                replacement='c8 03 00 b0 1f 21 01 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='0b 75 01 94 20 01 00 36',
                replacement='0b 75 01 94 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            )
        },
    ),
    Device(
        'Tetris',
        'CMF Phone 1',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='88 17 40 b9 08 02 00 34',
                replacement='88 17 40 b9 1f 20 03 d5',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='20 01 00 36 88 13 40 b9',
                replacement='1f 20 03 d5 88 13 40 b9',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='88 09 00 f0 00 51 08 b9 c0 03 5f d6',
                replacement='88 09 00 f0 1f 51 08 b9 c0 03 5f d6',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a fa 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 3a 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'LG8n',
        'Tecno Pova 4 Pro',
        {
            'stage1': PayloadStage(
                'stage1',
                0xFFFF000050F23D60,
                0xFFFF000050F049E0,
                description='Pre-platform initialization stage',
            ),
            'stage2': PayloadStage(
                'stage2',
                0xFFFF000050F1FCD0,
                0xFFFF000050F0CCE4,
                description='Pre-fastboot initialization stage',
            ),
            'stage3': PayloadStage(
                'stage3',
                0xFFFF000050F21020, # msdc_config_bus()
                0xFFFF000050F0CD00, # bl dprintf("%s:%d: Notify boot linux.\n")
                description='Linux initialization stage',
            ),
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='e8 02 00 b0 00 f1 0a b9 c0 03 5f d6',
                replacement='e8 02 00 b0 1f f1 0a b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security check - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
        },
    ),
    Device(
        'LH7n',
        'Tecno Pova 5',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='a8 03 00 d0 00 29 0d b9 c0 03 5f d6',
                replacement='a8 03 00 d0 1f 29 0d b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            )
        },
    ),
    Device(
        'LG7n',
        'Tecno Pova 4',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 02 00 f0 00 29 0a b9 c0 03 5f d6',
                replacement='c8 02 00 f0 1f 29 0a b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security check - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
        },
    ),
    Device(
        'Q25',
        'Zinwa Q25',
        {
            'stage1': PayloadStage(
                'stage1',
                0xffff000050f23670,  # unknown emmc_init() adjacent func
                0xffff000050f04a18,  # bl platform_init()
                description='Pre-platform initialization stage',
            ),
            'stage2': PayloadStage(
                'stage2',
                0xffff000050f1f690, # msdc_tune_cmdrsp()
                0xffff000050f0c858, # bl notify_enter_fastboot()
                description='Pre-fastboot initialization stage',
            ),
            'stage3': PayloadStage(
                'stage3',
                0xffff000050f209e0, # msdc_config_bus()
                0xffff000050f0c874, # bl dprintf("%s:%d: Notify boot linux.\n")
                description='Linux initialization stage',
            ),

            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='a8 02 00 b0 00 c1 09 b9 c0 03 5f d6',
                replacement='a8 02 00 b0 1f c1 09 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security check - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
        },
    ),
    Device(
        'peridotl',
        'Lenovo IdeaTab Pro / Xiaoxin Pad Pro 12.7',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='c8 04 00 90 00 f9 03 b9 c0 03 5f d6',
                replacement='c8 04 00 90 1f f9 03 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='88 17 40 b9 c8 01 00 34',
                replacement='88 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='1f 0d 00 71 21 01 00 54',
                replacement='1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'bypass_region_check': PatchStage(
                'bypass_region_check',
                pattern='ff 03 01 d1 fd 7b 01 a9 f5 13 00 f9 f4 4f 03 a9 fd 43 00 91 f3 03 00 aa bf c3 1f b8',
                replacement='00 00 80 52 c0 03 5f d6 f5 13 00 f9 f4 4f 03 a9 fd 43 00 91 f3 03 00 aa bf c3 1f b8',
                match_mode=MatchMode.ALL,
                description='Skip region check - allow crossflashing',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a fa 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 3a 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
    ),
    Device(
        'S666LN',
        'itel RS4',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='88 03 00 f0 00 e1 0c b9 c0 03 5f d6',
                replacement='88 03 00 f0 1f e1 0c b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            )
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'rodin',
        'Redmi Turbo 4/POCO X7 Pro',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='5f 24 03 d5 40 01 00 b4',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='28 17 40 b9 c8 01 00 34',
                replacement='28 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='3f 23 03 d5 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 44 00 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='3f 23 03 d5 fd 7b be a9 f4 4f 01 a9 fd 03 00 91 f3 03 00 aa 86 01 00 94',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='00 74 3d 91 c3 00 00 14 e8 0f 40 b9 1f 05 00 71 21 01 00 54',
                replacement='00 74 3d 91 c3 00 00 14 e8 0f 40 b9 1f 05 00 71 09 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot flashing regardless of lock state',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='e8 0f 40 b9 1f 05 00 71 81 00 00 54',
                replacement='e8 0f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot erasing regardless of lock state',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a f6 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 36 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='e8 04 00 d0 00 c1 01 b9 bf 23 03 d5',
                replacement='e8 04 00 d0 1f c1 01 b9 bf 23 03 d5',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'duchamp',
        'Redmi K70E / POCO X6 Pro 5G ',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='e0 01 00 b4 fd 7b be a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='48 04 00 f0 00 a1 04 b9 c0 03 5f d6',
                replacement='48 04 00 f0 1f a1 04 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='88 17 40 b9 c8 01 00 34',
                replacement='88 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='1f 0d 00 71 21 01 00 54',
                replacement='1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='1f 05 00 71 81 00 00 54 20 05 00 b0',
                replacement='1f 05 00 71 04 00 00 14 20 05 00 b0',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='f6 8f 00 94 60 01 00 34',
                replacement='f6 8f 00 94 16 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'spoof_custom_lock_state': PatchStage(
                'spoof_custom_lock_state',
                pattern='ff 43 05 d1 fd 7b 12 a9 fc 57 13 a9 f4 4f 14 a9 ',
                replacement='81 00 80 d2 01 00 00 b9 00 00 80 d2 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force custom lock state to always be LKS_LOCK',
            ),
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a fa 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 3a 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE
    ),
    Device(
        'dash',
        'Redmi Turbo 5 Max / POCO X8 Pro Max',
        {
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='e1 07 9f 1a f6 17 9f 1a 15 05 88 1a',
                replacement='e1 07 9f 1a 36 00 80 52 15 05 88 1a',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='3f 23 03 d5 c8 05 00 90 00 91 09 b9',
                replacement='3f 23 03 d5 c8 05 00 90 1f 91 09 b9',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='3f 23 03 d5 fd 7b be a9 f4 4f 01 a9 fd 03 00 91 f3 03 00 aa 7f 01 00 94',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'bypass_lock_control': PatchStage(
                'bypass_lock_control',
                pattern='1f 0d 00 71 21 01 00 54',
                replacement='1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute commands',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='f9 c7 01 94 80 00 00 34',
                replacement='f9 c7 01 94 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot flashing regardless of lock state',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='e8 07 40 b9 1f 05 00 71 81 00 00 54',
                replacement='e8 0f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Allow fastboot erasing regardless of lock state',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='28 17 40 b9 c8 01 00 34',
                replacement='28 17 40 b9 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE,
    ),
    Device(
        'xaga',
        'Redmi Note 11T Pro/Pro+/POCO X4 GT/Redmi K50i',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 3a 00 00 94',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='68 03 00 b0 00 49 02 b9 c0 03 5f d6',
                replacement='68 03 00 b0 1f 49 02 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='a8 1f 40 b9 1f 05 00 71 81 00 00 54',
                replacement='a8 1f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute erase',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='e8 07 40 b9 1f 05 00 71 21 01 00 54',
                replacement='e8 07 40 b9 1f 05 00 71 09 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute flash',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
            'sec_otp_ver_get': PatchStage(
                'sec_otp_ver_get',
                pattern='ff 43 01 d1 fd 7b 01 a9 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 fd 43 00 91 f3 03 01 aa bf c3 1f b8 c1 02 00 b4',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force otp verification to always return success',
            ),
        },
        cert_bypass=CertBypass.WRAP
    ),
    Device(
        'plato',
        'Xiaomi 12T',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 3a 00 00 94',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'force_green_state': PatchStage(
                'force_green_state',
                pattern='28 03 00 b0 00 49 02 b9 c0 03 5f d6',
                replacement='28 03 00 b0 1f 49 02 b9 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Force boot state to always be set to green',
            ),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'bypass_cmd_erase_lock_control': PatchStage(
                'bypass_cmd_erase_lock_control',
                pattern='a8 1f 40 b9 1f 05 00 71 81 00 00 54',
                replacement='a8 1f 40 b9 1f 05 00 71 04 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute erase',
            ),
            'bypass_cmd_flash_control': PatchStage(
                'bypass_cmd_flash_control',
                pattern='e8 07 40 b9 1f 05 00 71 21 01 00 54',
                replacement='e8 07 40 b9 1f 05 00 71 09 00 00 14',
                match_mode=MatchMode.ALL,
                description='Skip lock error branch - always execute flash',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_get_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            'spoof_lock_state': PatchStage(
                'spoof_lock_state',
                pattern='20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa',
                replacement='88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force lock state to always be LKS_LOCK',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52',
                replacement='00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Prevent LK from relocking seccfg',
            ),
            'sec_otp_ver_get': PatchStage(
                'sec_otp_ver_get',
                pattern='ff 43 01 d1 fd 7b 01 a9 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 fd 43 00 91 f3 03 01 aa bf c3 1f b8 c1 02 00 b4',
                replacement='e0 03 1f 2a c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Force otp verification to always return success',
            ),
        },
        cert_bypass=CertBypass.WRAP
    ),
    Device(
        'RMX3630',
        'realme 10 4G',
        {
            'sec_get_vfy_policy': PatchStage(
                'sec_get_vfy_policy',
                pattern='00 01 00 b4 fd 7b bf a9',
                replacement='00 00 80 52 c0 03 5f d6',
                match_mode=MatchMode.ALL,
                description='Don\'t enforce secure boot policy',
            ),
            'fastboot_unlock_verify': PatchStage(
                'fastboot_unlock_verify',
                pattern='fd 7b bd a9 fc 0b 00 f9 f4 4f 02 a9 fd 03 00 91 ff 07 40 d1 ff 43 09 d1',
                replacement='00 00 80 52 c0 03 5f d6 f4 4f 02 a9 fd 03 00 91 ff 07 40 d1 ff 43 09 d1',
                match_mode=MatchMode.ALL,
                description='Bypass OPLUS fastboot_unlock_verify serial/RSA check',
            ),
            # Stock LK shows a yellow "Orange State" warning and waits
            # five seconds when the bootloader is unlocked.  Skip only
            # the state == 2 orange-warning block; the state 1/3 paths
            # (boot menu and friends) and the normal unlocked boot flow
            # stay untouched.  The branch at 0xFFFF000050F53F9C is
            # changed from b.ne to an unconditional b to the function's
            # common return path.
            'quiet_orange_state': PatchStage(
                'quiet_orange_state',
                pattern='1f 05 00 71 20 04 00 54 1f 0d 00 71 e0 03 00 54 1f 09 00 71 41 03 00 54 c3 b0 ff 97',
                replacement='1f 05 00 71 20 04 00 54 1f 0d 00 71 e0 03 00 54 1f 09 00 71 1a 00 00 14 c3 b0 ff 97',
                partition='lk',
                match_mode=MatchMode.FIRST,
                description='Skip the unlocked-bootloader warning and 5s delay',
            ),
            # The stock entry path clears the screen, prints the small
            # "[Fastboot    Mode] " banner, and then calls the OPLUS
            # unlock-verify UI wrapper.  That wrapper clears the screen
            # again, so the banner vanishes and only the
            # "fastboot_unlock_verify ok" line remains.  Skip the wrapper
            # (the verify return value is already forced elsewhere) and
            # print a banner that is unmistakable.
            'fastboot_banner': PatchStage(
                'fastboot_banner',
                pattern='5b 46 61 73 74 62 6f 6f 74 20 20 20 20 4d 6f 64 65 5d 20 0a 00',
                replacement='2a 2a 20 46 41 53 54 42 4f 4f 54 20 4d 4f 44 45 20 2a 2a 0a 00',
                partition='lk',
                match_mode=MatchMode.FIRST,
                description='Show a clear fastboot-mode banner',
            ),
            'fastboot_banner_keep': PatchStage(
                'fastboot_banner_keep',
                pattern='49 3a 01 94',
                replacement='1f 20 03 d5',
                partition='lk',
                match_mode=MatchMode.FIRST,
                description='Keep the fastboot banner instead of the verify UI',
            ),
            # Disabled on purpose: the stock realme 14.0.0.2710 ROM's
            # libfs_avb/fastbootd treat "green" as locked, so forcing the
            # boot state to green makes the stock ROM bootloop.  Re-enable
            # only after patching libfs_avb and fastbootd on the ROM side.
            #'force_green_state': PatchStage(
            #    'force_green_state',
            #    pattern='88 03 00 b0 00 a9 0f b9 c0 03 5f d6',
            #    replacement='88 03 00 b0 1f a9 0f b9 c0 03 5f d6',
            #    match_mode=MatchMode.ALL,
            #    description='Force boot state to always be set to green',
            #),
            'bypass_security_control': PatchStage(
                'bypass_security_control',
                pattern='e8 0b 40 b9 1f 0d 00 71 21 01 00 54',
                replacement='e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5',
                match_mode=MatchMode.ALL,
                description='Skip security error branch - always execute commands',
            ),
            'spoof_sboot_state': PatchStage(
                'spoof_sboot_state',
                pattern='fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52 c9',
                replacement='48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5 c9',
                match_mode=MatchMode.ALL,
                description='Force sboot state to always be ATTR_SBOOT_ONLY_ENABLE_ON_SCHIP',
            ),
            # Intentionally omitted: on this LK the usual spoof_lock_state
            # pattern only matches the boot-menu wrapper (boot_menu_select),
            # not the real lock-state getter.  Patching it there writes 4 as
            # the menu selection and breaks the Vol- boot menu.  The real
            # lock state is left stock; fastboot_unlock_verify,
            # bypass_security_control, and dont_relock_seccfg cover the
            # unlock/flashing paths we need.
            'avb_allow_verification_error': PatchStage(
                'avb_allow_verification_error',
                pattern='f3 03 05 aa f9 03 04 2a fa 03 03 2a',
                replacement='f3 03 05 aa f9 03 04 2a 7a 00 00 32',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force AVB_SLOT_VERIFY_FLAGS_ALLOW_VERIFICATION_ERROR',
            ),
            'dont_relock_seccfg': PatchStage(
                'dont_relock_seccfg',
                pattern='fd 7b bd a9 fc 0b 00 f9 f4 4f 02 a9 fd 03 00 91 ff 03 10 d1 f3 03 00 aa e0 03 00 91 02 80 80 52',
                replacement='c0 03 5f d6 fc 0b 00 f9 f4 4f 02 a9 fd 03 00 91 ff 03 10 d1 f3 03 00 aa e0 03 00 91 02 80 80 52',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Prevent double_check_lock_state from relocking seccfg on RPMB mismatch',
            ),

            # boot_mode_check() normally shows the "Select Boot Mode" menu
            # when Vol- is held, and only enters fastboot if the menu result
            # happens to be 3.  We want a deterministic Vol- + Power combo,
            # so short-circuit the menu block: if vol_down_key_check() says
            # the key is held, write boot mode 0x63 (fastboot) directly.
            # The unchanged tbz keeps the stock PMIC/normal-boot path when
            # Vol- is not held.
            'vol_down_force_fastboot': PatchStage(
                'vol_down_force_fastboot',
                pattern='5a 01 00 94 00 01 00 36 28 00 80 52 e0 03 00 91 e8 03 00 b9',
                replacement='5a 01 00 94 00 01 00 36 68 0c 80 52 74 00 00 14 1f 20 03 d5',
                partition='lk',
                match_mode=MatchMode.ALL,
                description='Force LK fastboot when Vol Down is held at boot',
            ),

            # Optional payload stages.  This device boots from UFS, so
            # platform_init() takes the ufs_init() branch and never calls
            # emmc_init().  Place the stages in the eMMC card-init code
            # (mmc_init_card_stage1/stage2, mmc_switch, mmc_hs200_tune_cmd)
            # instead of the zero-filled area near 0xFDBFBC, which is a live
            # zero-initialized data array and corrupts boot if written.
            # The first address is the payload base; the second is the BL
            # call site that gets redirected to it.
            'stage1': PayloadStage(
                'stage1',
                0xFFFF000050F2E364,
                0xFFFF000050F04CC0,  # bl platform_init()
                enabled=False,
                description='Pre-platform initialization stage (disabled: log dump needs the space)',
            ),
            'stage2': PayloadStage(
                'stage2',
                0xFFFF000050F2E368,
                0xFFFF000050F0E3EC,  # bl notify_enter_fastboot()
                description='Pre-fastboot initialization stage',
            ),
            # Stage3 is not a boot-path payload: it lives at the
            # seccfg_get_lock_state() entry and applies the persistent
            # bldr_spoof toggle.  It must be reached with a b (not a
            # bl) so the original caller's x30 stays intact; when the
            # spoof is off it continues with the stock function body.
            'stage3': PayloadStage(
                'stage3',
                0xFFFF000050F2EB00,
                0xFFFF000050F82AE0,  # seccfg_get_lock_state()
                branch=True,
                description='Bootloader lock-state spoof hook',
            ),
        },
        cert_bypass=CertBypass.OVERRIDE,
    ),
]
