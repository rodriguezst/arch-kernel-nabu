# / AArch64 Xiaomi Pad 5
# Maintainer: rodriguezst <git@rodriguezst.es>

buildarch=8

pkgbase=linux-nabu
pkgver=7.3.11
_kernelname=${pkgbase#linux}
_desc="AArch64 Xiaomi Pad 5"
_srcname="linux-${pkgver/%.0/}"
_dtbfile='qcom/sm8150-xiaomi-nabu.dtb'
pkgrel=1
arch=('aarch64')
url="https://www.kernel.org/"
license=('GPL2')
makedepends=('xmlto' 'docbook-xsl' 'kmod' 'inetutils' 'bc' 'git' 'libelf' 'uboot-tools' 'dtc' 'python3' 'systemd-ukify' 'sbsigntools')
options=('!strip')
source=("https://cdn.kernel.org/pub/linux/kernel/v${pkgver%%.*}.x/${_srcname}.tar.xz"
        'config'
        '0001-Linux-7.3-Xiaomi-Pad-5-nabu-support.patch'
        '0002-nabu-kernel-fixes-for-GPU-q6v5-handover-VPU-resume.patch'
        '0003-nabu-fix-BT-dying-after-suspend-geni-irq-masked-in-s.patch'
        '0004-nabu-wire-pm8150b-vbus-reg-to-typec-connector-fixes-.patch'
        '0005-nabu-bring-xiaomi-keyboard-MCU-up-at-probe-fixes-fir.patch'
        '0006-dts-qcom-sm8150-wire-GPU-DDR-bandwidth-votes.patch'
        '0007-nabu-fix-auto-wakeup-on-suspend-ln8000-IRQ-and-rtc-e.patch'
        '0008-power-supply-idtp9418-fix-pen-detection-detach-and-D.patch'
        '0009-power-supply-qcom_bms-fix-PMIC-handover-resume-and-p.patch'
        '0010-arm64-dts-qcom-sm8150-fix-audio-widgets-routing-and-.patch'
        '0011-power-supply-idtp9418-use-regmap-bulk-read-write-and.patch'
        '0012-gpiolib-migrate-max77826-nt36xxx-and-xiaomi_keyboard.patch'
        '0013-slimbus-qcom-ngd-ctrl-use-a-safe-10-second-timeout-f.patch'
        '0014-Input-pm8941-pwrkey-settle-key-release-before-arming.patch'
        '0015-kernel-power-irq-time-remove-out-of-tree-s2idle-grac.patch'
        '0016-arm64-dts-qcom-sm8150-xiaomi-nabu-drop-qcom-s2idle-w.patch'
        '0017-power-supply-qcom_bms-migrate-to-system_dfl_wq.patch'
        '0018-Input-nt36523-avoid-duplicate-GPIO-request-in-nvt_gp.patch'
        '0019-misc-fastrpc-fix-7.3-soc_data-probe-and-update-nabu_.patch'
        '0020-Input-gpio_keys-keep-blocking-switch-notifiers-out-o.patch'
        '0021-Revert-regulator-qcom-rpmh-readback-voltage-bypass-m.patch'
        '0022-misc-fastrpc-preserve-legacy-context-ID-encoding-for.patch'
        '0023-misc-fastrpc-i2c-fix-7.3-payload-framing-and-SM8150-.patch'
        '0024-net-qrtr-fix-outbound-packet-gating-for-internal-end.patch'
        '0025-media-iris-port-SM8150-Xtensa-VPU5-hardware-support-.patch'
        '0026-arm64-dts-qcom-sm8150-xiaomi-nabu-limit-UFS-to-HS-G3.patch'
        '0027-net-qrtr-revert-upstream-HELLO-gating-regressions.patch'
        '0028-media-iris-fix-SM8150-dual-VCODEC-power-sequence-and.patch'
        '0029-power-supply-qcom_smb5-use-50-mA-current-steps.patch'
        '0030-power-supply-qcom_smb5-use-the-Type-C-Rp-current-whe.patch'
        '0031-usb-typec-mux-fsa4480-register-stub-switch-when-not-.patch'
        '0032-media-iris-fix-SM8150-VPU5-runtime-PM-and-restore-Ge.patch'
        '0033-nabu-fix-s2idle-suspend-abort-restore-s2idle-grace-f.patch'
        '0034-nabu-release-7.3.1-1-and-clean-up-device-tree-model-.patch'
        '0035-nabu-fix-120-60Hz-dfps-switching-end-to-end.patch'
        '0036-nabu-nt36523-close-pen-device-on-suspend-release-on-.patch'
        '0037-nabu-charging-fixes-BMS-authenticators-direct-charge.patch'
        '0038-nabu-q6asm-audio-tweak.patch'
        '0039-ASoC-qcom-q6afe-recover-an-AFE-port-left-running-in-.patch'
        '0040-arm64-dts-qcom-sm8150-xiaomi-nabu-add-wired-headphon.patch'
        '0041-nabu-keep-the-TDDI-touch-sync-in-step-across-blank-o.patch'
        '0042-nabu-fix-60Hz-VFP-porch-timing-and-charger-status-lo.patch'
        '0043-power-supply-qcom_smb5-fix-USB_IN-voltage-and-curren.patch'
        '0044-power-supply-ln8000-return-USB-input-current-instead.patch'
        '0045-power-supply-qcom_bms-add-TI-BQ25970-direct-charger-.patch'
        '0046-media-qcom-iris-restore-cached-capture-and-decode-or.patch'
        '0047-Revert-power-supply-qcom_bms-add-TI-BQ25970-direct-c.patch'
        '0048-packages-linux-nabu-73-bump-to-7.3.3-3-and-enable-ps.patch'
        '0049-arm64-dts-qcom-sm8150-route-SPMI-summary-interrupt-t.patch'
        '0050-clk-qcom-camcc-sm8150-configure-test_ctl_hi_val-for-.patch'
        '0051-arm64-dts-qcom-nabu-keep-camera_vdig_1p2-regulator-a.patch'
        '0052-media-iris-make-VPU-power-off-idempotent-to-prevent-.patch'
        '0053-input-touchscreen-nt36523-wake-IC-before-firmware-re.patch'
        '0054-ASoC-codecs-wcd934x-stop-capture-port-before-tearing.patch'
        '0055-usb-typec-qcom-pmic-typec-consider-debounce-done-as-.patch'
        '0056-media-iris-fix-locking-in-gen1-sys_power_control-and.patch'
        '0057-power-supply-idtp9418-implement-.poll-file-operation.patch'
        '0058-media-iris-skip-restricted-IOVA-reservation-for-lega.patch'
        '0059-power-supply-qcom_bms-fix-charger-disconnect-detecti.patch'
        '0060-media-iris-gen1-filter-non-system-events.patch'
        '0061-media-iris-gen1-add-10-bit-P010-and-TP10-formats.patch'
        '0062-media-iris-vb2-propagate-session-open-errors.patch'
        '0063-media-iris-gen1-enforce-VP9-DPB-minimum-and-display-.patch'
        '0064-media-iris-gen1-allocate-VP9-extradata-DMA-buffer.patch'
        '0065-media-iris-sync-sm8150_data-firmware_desc-with-upstr.patch'
        '0066-media-qcom-iris-tear-down-legacy-VPU5-core-on-system.patch'
        '0067-Revert-ASoC-qcom-q6asm-Reset-PCM-positions-when-prep.patch'
        '0068-Revert-ASoC-codecs-wcd934x-stop-capture-port-before-.patch'
        '0069-media-qcom-camss-vfe-init-every-line-s-pads-before-r.patch'
        '0070-media-qcom-camss-camss_find_sensor-an-entity-without.patch'
        '0071-media-qcom-camss-Power-pipeline-only-when-streaming.patch'
        '0072-media-qcom-camss-csid-put-the-parent-VFE-when-power-.patch'
        '0073-arm64-dts-qcom-sm8150-xiaomi-nabu-enable-UFS-inline-.patch'
        '0074-media-iris-honour-the-VP9-DPB-minimum-for-legacy-VPU.patch'
        '0075-media-iris-fix-use-after-free-of-the-m2m-context-dur.patch'
        '0076-media-iris-Fix-runtime-PM-reference-imbalance-on-fai.patch'
        '0077-media-iris-Fix-out-of-bounds-read-in-timestamp-metad.patch'
        '0078-media-qcom-iris-release-OPP-constraints-on-VPU-power.patch'
        '0079-media-qcom-iris-venc-drop-operating-rate-to-match-sp.patch'
        '0080-media-iris-enable-VP8-decode-on-legacy-VPU5.patch'
        '0081-media-iris-scope-VP8-decode-to-SM8150-legacy-VPU5.patch'
        '0082-power-supply-qcom_bms-add-charge-thresholds-for-nabu.patch'
        '0083-power-supply-qcom_bms-document-smb_chip-hold-fields-.patch'
        '0084-misc-fastrpc-fix-remote-heap-and-mmap-error-paths.patch'
        'linux.preset')
sha256sums=('8113b22d40f3b971283e134e5c666b3ad7f3874d9c1e9bbc0356ca3ff6cfc65e'
            'ea0495882077f8f0a7e8a16442c8c76214c47965434ae2feeacc82798c01af9a'
            'ae7ee674d19ec15cc522b3935d8abe500cee6abf886ab42eabe264d858698cf3'
            '2381d694761f7eda31877dde324e0efaf2a78aad8248ad28b84a33d705e12af5'
            '9e61391e0abf9e8291fbcdeb8f0cbbc6e8132a82796ec819b44a0c8697ea42ac'
            '3b96ce2e5a05e5deea9e680ba80825b9f3871c6c93b7bd10786b97650068e22b'
            '9732cec8283c4d0cc18e87de0dc82432b843da679bbf75de6d47a38e317681b7'
            '2de80689a6861f432aff88f93013bfb11fb1aa4ba1c4d53170c75390f3d1eb04'
            '63c5b890ae738289f60c541af3d21fb22b4f7b170268d06b6c07a5b527cc6492'
            'fd4b6dbf3c81f740fb061410df7c22ed58eac49df6d5074c32a8112479b3dfdf'
            '739b4408c8be2036c84578f4c1a88c55a5f52f5e4d25cbe1be0f6b0d9c766617'
            '1d739b10ed3a3d0c1490d58a58126fbe75da243fb198f37504cf274e85215d0a'
            '8d5990c97dd1fe69d95d449c6f661c49fdc7abbd83e7d6c624ccb9e8b20dff07'
            '802be19750347fc8cdd59b826860bb16a1eb466ab56409915050ff945e12907e'
            'e6553fecf1f0be326bfd93c0652308b055ba42f5238e2296d47fcfc03b5e0836'
            'f7fd63138b56305fff275583d581772727635a2b08e9c89ed658d21e23efddec'
            'f70ae0240abc4eb91411d087876124eee2287389a63467e846bd9b6197dd513e'
            'c90ace37a2e489833b66bc82e6859da72b06a994802dc49d7a94de089ad92e29'
            'f19b4cbb238cdc56905716875e3437f8487cffbe702af03149e981dfef4f6d8d'
            'c0c781a1f64ee67a77a33e3260a095bc88f215aa2b67b1117e8f15e0c04a74e2'
            '4cb18e79c3df5f7f4ced3c02005ebc996d759be42c83b338c1815732c93d9044'
            '8eecb131f573c17f0f6a0782914775268f65b6b37fa07909e172048b69c48518'
            'f6aaeb38211bfda710460cfab401f10c75b1634ebe824d8ed92893ba14d6495f'
            'ecbbc36a0c8438f3514b6e84dfd82ded84992829318761e573e534022d479be7'
            'cf0ce9933dec7c5699bbf286ce147c3b4717dd00b8d10e5a1b30600b921f60b4'
            'a87669f006a7e0cd5b40ae3de2ab074670135c826cb02c77a66b5b1f54c1220e'
            '876c3ebeccbb703ffda6f037103c53eba9540733e781a944f06c40b290cb83d1'
            '2a435e00dca0f518cb22dfd8e4532d16d2e3879e7ab3055168a22ae4b341548d'
            '021c1bcaaabfef5d5f3b3c97c4d772633131fe07a7469d4ed6a419733de84c58'
            '0f645ad440a407ecb2a4b527674addd7b2b860ac5dd19eb8a2d3964556ccc43d'
            '7bff70333845b14617fa9fb8c1a45652fbf88644e0b80c8381ddd1d365ad218a'
            'c5cee91b3b8fe529a84fa1a4a9292347b8720b073b36396c67444b8c3ce93086'
            '918ad6fd14278fb402d63d6749b1f5496ae5e29d4120ecafbe34858a419c00e3'
            'b48e078a9e97be2352df4f9afe799c4f73cd8053a1f09e4efbbe0934dbbc5748'
            '3367a199c1ff0a9169f262305128df94f447acc84b4e692891255826b961858d'
            '44104cc182670f0afd991c434b26a11a5e67f140b59277db5c4c70df381c1a17'
            'e4d37ae08eaf6dbf2be0a92e468612b833f5b86f8debace44b35986976ff386b'
            '5648b09fdba5dc37add2935406c963398f82b6bf722d4c00e76fe43af65f3fd1'
            '7e14d44457b3a0deb8b458b9ac964b6289e5b30555a0c7ab0747825f98fa27d0'
            'ffcd51a89e8ac41c9b74679a3f9e25231de227da418c1ab3d67fffe774d30d90'
            '12a43e6dca6864b4ee6e61ba36b3205a36a38c75abbee0372547b1a5b7fb179b'
            '8f5edea9ce20966336010b85109c9fd5a32a2e4a11a33c02fd882b3df192d15f'
            '4693ff59c5e34ace70a6b207bb487c823d4d652a8698a427bbcc36682a600184'
            '4ac0658fbc7faf4b51ae87d307726cbc4dbe9c5d42922adf1c74df9ad9dba862'
            '42a5011e7e5bd718114abc3e4877909abe5f4ad4e04e0bce0efa5e66ed0d33cb'
            'f618f6cf29497d329859a919a3a6b1c13639468f123df8753ff630b1f4581c62'
            '1cba1b93bc5180302e7496037edda4da36311ace70a6b686beab7b44b8e3f6d9'
            '3fcc5feeea1faa29b24f1d4d16b93513a37a0f41c5f1b7bcf1ea91f758c79240'
            '2edafe4176084938a66a96a195c48bf5fe06c4e0c9218921057892967dc44e3f'
            '3ba8eeed0d6f0ffd166e476b0f90a0aa310a4ef9ec3445dd18183c6f1ff14e69'
            'a548c1c2dc5bbba4197a1bf7ef8e9b1515641d904952ed0dbb8eaefc47592b7c'
            'caac4634d1197afa7db9d52cb42d9de1815cd4ff30f25a1234b228f901b046bc'
            '2e4d7c4a698ea8f3342f4014f0fe0f9345fef88a0a9b02f93a0337f25da27e52'
            'b514d7d91b0f10734113ffba3f9b81dbd4896838754e4d1b25aa76ceb3fb4d08'
            'd194999bbfbba47df30cb7864c52cda1b12e5be648d7a12da827930494b9acc1'
            'e9bf8eebc2bee37f87d6bd51661afb26579b5f974360990691531513ee7b8568'
            'c1a98b8f5155be44a5bb840ac7c590df01281108d0b88951a68d85f719d92885'
            '046e44c26864175381a4a837accb8e01f471f1da32dd028d88f95855c6e37e8f'
            '9cff3f749d97a15ca478b73e99e74d0b65d32d6809702d16e237352ef2a922fe'
            'bbf489897f8ed57dbdd70142334beaffa0ce1ead73f9e9e6339ea08626a95cbd'
            '8f0b04fbc7ce5bc218a6c6aa99add3998ffeff9993d469475a36aa718ab15fb4'
            '5e4eaa485320d36926d246180edd25e3ef3f88bd544a75d13fb1a6f4e5324db2'
            '23624d0fec88e959f08da62d4845f039124640fcf1e56f2de93d3c56b8abeac9'
            '97556835aa09c2f75b50f0a517ec671566c2002f28f2a0af55203a1a6a4bfe54'
            'fc68b026f923bde963c5c32e93e94fa2646578ef39c25d2290f4886d57fbc241'
            '40834c3596959903b64e408323c47f10969fd6eff8dcef12d92b23900ad84abb'
            'a61ee2856b7401735a53a9b37447c0514975974c5280cdd61b7cec9c367a45a1'
            '48db7086ddd61a4ffcd8669b84d4d196ebd29d647f79fcc2ffafcbdd3fc82e27'
            '46ecdfdf6f065d284e661ede80881af45bcc665f154f5e86963502457f3339e3'
            '009b65aeaf52d8a9fa68a173a9cffa530c8496bbf911a5dc357f83a8f4de8399'
            '5c404c9c94ddd7ec6c4866cdce6ea2fba378dffeefe5245e446fccb54e3c384b'
            '8bfeb2d2f0b8f94656f13c23008a4a91ff1435c262b23d760adf1c3eae0c71c9'
            'a437c03a067a0abe26ea26dc484b0ca44ed776e6d6ae2dd65cd5cf0e8a5264f3'
            '9257c57a52988b97452cf14981dc6317e0397fb4160a0e3a019ad0bd8ee8a2c9'
            '2484cb8cee8adfa90be00e01dee517099c2d81a2ec5a51f341c8b557ee5b9ce1'
            '80dc3233a8adadc56b062e007a493ff7e74653c09c559e77ff7314f0ca1260b0'
            '0c0289c4f042888aa14c567c64f203b78fe2e019283ab5d50a67ead6a412dcfd'
            'c61244bca4b3b9c48e70e3b6fb941989775691c60d9e7dc69e5c334339395072'
            'd02e8d698be1d23fe283259479d549546ca62d49f07e4d4402c232ab0008e465'
            '1670eb926f1852c8b9b34610cb616777a6ff1fc1ed8894c6b56b14bb0693c70b'
            '89c8008cc7130e26dd5195618796bf9e55c900477b079272fda6d906111d14ed'
            '6ef98a90184d10b376c7e035b8bd6850d707a3db1dc5de80b26d34c267bda054'
            '98138ad79fe35c065a9df7a118347b522b627eea2f493646cb7456bdac83b280'
            '5c209b9dc2d7d6f60abcb914b8fa24c4e18f521895d9ec1adac48c8491320ff0'
            'cfdce674aa4844aeba58293e67ec6526e8f8e7373781016f261bd75806eff0f7'
            '83fa3852a96f3c58240f5fd2f51ed55a9ca9cdc2b9fd1f8050f175b18e0ff54e'
            '4521b5fc8964affe10f14c5bfa3ca9d12011c986f1f07d9d150d0726308fb9a1')

prepare() {
  cd $_srcname

  echo "Setting version..."
  echo "-$pkgrel" > localversion.10-pkgrel
  echo "${pkgbase#linux}" > localversion.20-pkgname

  local src
  for src in "${source[@]}"; do
    src="${src%%::*}"
    src="${src##*/}"
    [[ $src = *.patch ]] || continue
    msg2 "Applying patch: $src..."
    patch -Np1 --fuzz=0 < "../$src"
  done

  cat "${srcdir}/config" > ./.config
  make olddefconfig
}

build() {
  cd ${_srcname}

  # get kernel version
  make prepare
  make -s kernelrelease > version

  # build!
  unset LDFLAGS
  make ${MAKEFLAGS} Image Image.gz modules
  # Generate device tree blobs with symbols to support applying device tree overlays in U-Boot
  make ${MAKEFLAGS} DTC_FLAGS="-@" dtbs
}

_package_common() {
  echo "Installing boot image and dtbs..."
  install -Dm644 arch/arm64/boot/Image "${pkgdir}/boot/vmlinux-${kernver}"
  install -Dm644 arch/arm64/boot/Image.gz "${pkgdir}/boot/vmlinuz-${kernver}"
  install -Dm644 arch/arm64/boot/dts/${_dtbfile} "${pkgdir}/boot/dtb-${kernver}"

  echo "Installing modules..."
  make INSTALL_MOD_PATH="$pkgdir/usr" INSTALL_MOD_STRIP=1 DEPMOD=/doesnt/exist modules_install

  # remove build link
  rm "$pkgdir/usr/lib/modules/$kernver/build"

  # The Nabu Iris driver denies video device opens until firmware boot is enabled.
  install -Dm644 /dev/stdin "$pkgdir/usr/lib/modprobe.d/linux-nabu.conf" <<EOF
options qcom_iris allow_fw_boot=1 cached_capture=1
EOF
}

_package() {
  pkgdesc="The Linux Kernel and modules - ${_desc}"
  depends=('coreutils' 'linux-firmware' 'kmod' 'mkinitcpio>=0.7')
  optdepends=('wireless-regdb: to set the correct wireless channels of your country')
  provides=("linux=${pkgver}" "KSMBD-MODULE" "WIREGUARD-MODULE")
  conflicts=('linux')
  install=${pkgname}.install

  cd $_srcname
  local kernver="$(<version)"

  _package_common

  # sed expression for following substitutions
  local _subst="
    s|%PKGBASE%|${pkgbase}|g
    s|%KERNVER%|${kernver}|g
  "

  # install mkinitcpio preset file
  sed "${_subst}" ../linux.preset |
    install -Dm644 /dev/stdin "${pkgdir}/etc/mkinitcpio.d/${pkgbase}.preset"

  # rather than use another hook (90-linux.hook) rely on mkinitcpio's 90-mkinitcpio-install.hook
  # which avoids a double run of mkinitcpio that can occur
  install -d "${pkgdir}/usr/lib/initcpio/"
  echo "dummy file to trigger mkinitcpio to run" > "${pkgdir}/usr/lib/initcpio/$(<version)"
}

_package-uki() {
  pkgdesc="The Linux Kernel and modules - ${_desc} (UKI)"
  depends=('coreutils' 'linux-firmware' 'kmod')
  optdepends=('wireless-regdb: to set the correct wireless channels of your country')
  provides=("linux=${pkgver}" "KSMBD-MODULE" "WIREGUARD-MODULE")
  conflicts=('linux')
  #install=${pkgname}.install

  cd $_srcname
  local kernver="$(<version)"

  _package_common

  if [[ ! -f "$SB_SIGN_KEY" || ! -f "$SB_SIGN_CERT" ]]; then
    error "**********************************************"
    error "To build UKI version, you MUST provide:"
    error "1. SB_SIGN_KEY:    Path to private key"
    error "2. SB_SIGN_CERT:   Path to certificate"
    error "Set these via environment variables:"
    error "   export SB_SIGN_KEY=/path/to/key"
    error "   export SB_SIGN_CERT=/path/to/cert"
    error "**********************************************"
    exit 1
  fi

  # Set cmdline parameters
  local cmdline_quiet="quiet splash loglevel=3 systemd.show_status=auto rd.udev.log_level=3 vt.global_cursor_default=0"
  local cmdline_root="root=PARTLABEL=linux rw"
  local cmdline_console="console=tty0"
  local cmdline_other="systemd.gpt_auto=no cryptomgr.notests"

  # Generate and sign UKI
  mkdir -p "${pkgdir}/boot/efi/EFI/arch"
  ukify build \
    --linux="${pkgdir}/boot/vmlinux-${kernver}" \
    --cmdline="${cmdline_console} ${cmdline_root} ${cmdline_quiet} ${cmdline_other}" \
    --uname="${kernver}" \
    --devicetree="${pkgdir}/boot/dtb-${kernver}" \
    --os-release="Arch Linux ARM" \
    --secureboot-private-key="$SB_SIGN_KEY" \
    --secureboot-certificate="$SB_SIGN_CERT" \
    --output="${pkgdir}/boot/efi/EFI/arch/uki-${kernver}.efi"
}

_package-headers() {
  pkgdesc="Header files and scripts for building modules for linux kernel - ${_desc}"
  provides=("linux-headers=${pkgver}")
  conflicts=('linux-headers')

  cd $_srcname
  local builddir="$pkgdir/usr/lib/modules/$(<version)/build"

  echo "Installing build files..."
  install -Dt "$builddir" -m644 .config Makefile Module.symvers System.map \
    localversion.* version vmlinux
  install -Dt "$builddir/kernel" -m644 kernel/Makefile
  install -Dt "$builddir/arch/arm64" -m644 arch/arm64/Makefile
  cp -t "$builddir" -a scripts

  # add xfs and shmem for aufs building
  mkdir -p "$builddir"/{fs/xfs,mm}

  echo "Installing headers..."
  cp -t "$builddir" -a include
  cp -t "$builddir/arch/arm64" -a arch/arm64/include
  install -Dt "$builddir/arch/arm64/kernel" -m644 arch/arm64/kernel/asm-offsets.s
  mkdir -p "$builddir/arch/arm"
  cp -t "$builddir/arch/arm" -a arch/arm/include

  install -Dt "$builddir/drivers/md" -m644 drivers/md/*.h
  install -Dt "$builddir/net/mac80211" -m644 net/mac80211/*.h

  # https://bugs.archlinux.org/task/13146
  install -Dt "$builddir/drivers/media/i2c" -m644 drivers/media/i2c/msp3400-driver.h

  # https://bugs.archlinux.org/task/20402
  install -Dt "$builddir/drivers/media/usb/dvb-usb" -m644 drivers/media/usb/dvb-usb/*.h
  install -Dt "$builddir/drivers/media/dvb-frontends" -m644 drivers/media/dvb-frontends/*.h
  install -Dt "$builddir/drivers/media/tuners" -m644 drivers/media/tuners/*.h

  # https://bugs.archlinux.org/task/71392
  install -Dt "$builddir/drivers/iio/common/hid-sensors" -m644 drivers/iio/common/hid-sensors/*.h

  echo "Installing KConfig files..."
  find . -name 'Kconfig*' -exec install -Dm644 {} "$builddir/{}" \;

  echo "Removing unneeded architectures..."
  local arch
  for arch in "$builddir"/arch/*/; do
    [[ $arch = */arm64/ || $arch == */arm/ ]] && continue
    echo "Removing $(basename "$arch")"
    rm -r "$arch"
  done

  echo "Removing documentation..."
  rm -r "$builddir/Documentation"

  echo "Removing broken symlinks..."
  find -L "$builddir" -type l -printf 'Removing %P\n' -delete

  echo "Removing loose objects..."
  find "$builddir" -type f -name '*.o' -printf 'Removing %P\n' -delete

  echo "Stripping build tools..."
  local file
  while read -rd '' file; do
    case "$(file -bi "$file")" in
      application/x-sharedlib\;*)      # Libraries (.so)
        strip -v $STRIP_SHARED "$file" ;;
      application/x-archive\;*)        # Libraries (.a)
        strip -v $STRIP_STATIC "$file" ;;
      application/x-executable\;*)     # Binaries
        strip -v $STRIP_BINARIES "$file" ;;
      application/x-pie-executable\;*) # Relocatable binaries
        strip -v $STRIP_SHARED "$file" ;;
    esac
  done < <(find "$builddir" -type f -perm -u+x ! -name vmlinux -print0)

  echo "Adding symlink..."
  mkdir -p "$pkgdir/usr/src"
  ln -sr "$builddir" "$pkgdir/usr/src/$pkgbase"
}

pkgname=("${pkgbase}" "${pkgbase}-headers" "${pkgbase}-uki")
for _p in ${pkgname[@]}; do
  eval "package_${_p}() {
    _package${_p#${pkgbase}}
  }"
done
