#include "fastboot.h"
#include "debug.h"
#include "common.h"
#include "device_config.h"
#include "string.h"

static int is_spoofing_enabled(void) {
    const char *val = get_env(BLDR_SPOOF_ENV);
    return val && val[0] == '1' && val[1] == '\0';
}

static void publish_spoofing(void) {
    fastboot_publish("is-spoofing", (char *)(is_spoofing_enabled() ? "1" : "0"));
}

void cmd_bldr_spoof(const char *arg, void *data, unsigned int sz) {
    const char *option = arg;
    int target;

    (void)data;
    (void)sz;

    while (*option == ' ')
        option++;

    if (strcmp(option, "status") == 0) {
        fastboot_info(is_spoofing_enabled() ? "enabled" : "disabled");
        publish_spoofing();
        fastboot_okay("");
        return;
    }

    if (strcmp(option, "on") == 0)
        target = 1;
    else if (strcmp(option, "off") == 0)
        target = 0;
    else {
        fastboot_fail("Usage: oem bldr_spoof <on|off|status>");
        return;
    }

    if (set_env(BLDR_SPOOF_ENV, target ? "1" : "0") != 0) {
        fastboot_fail("Could not save setting.");
        return;
    }

    fastboot_info(target ? "spoof on; reboot. Stock ROM bootloops!" : "spoof off; reboot.");
    publish_spoofing();
    fastboot_okay("");
}

#define LOGDUMP_MAGIC 0x3230474f4c584d52ULL /* "RMXLOG02" */

struct logdump_header {
    uint64_t magic;
    uint64_t log_va;
    uint32_t log_size;
    uint32_t pstore_size;
    uint64_t pstore_va;   // 0: pstore was read through the expdb partition
    uint32_t pstore_crc;  // KEDUMP CRC32 of the pstore blob
    uint32_t hdr_size;
};

// The transport write path is only exercised with small responses by the
// stock code, so feed it page-sized chunks instead of one huge buffer.
#define FB_WRITE_CHUNK 0x1000

static int fb_raw_write(const void *buf, size_t len) {
    void *transport = *(void **)FASTBOOT_TRANSPORT_PTR_ADDR;
    int (*write_fn)(const void *, size_t, unsigned) =
        *(int (**)(const void *, size_t, unsigned))
            ((char *)transport + FASTBOOT_TRANSPORT_WRITE_OFF);
    const uint8_t *p = buf;

    // The USB write can complete short; keep feeding it until the whole
    // buffer has been accepted, otherwise the next response overwrites the
    // still-busy endpoint and the host never sees it.  Also steer clear of
    // 64-byte multiples: the controller appends a zero-length packet for
    // those, and the host would read that ZLP as the next status response.
    while (len) {
        size_t chunk = len > FB_WRITE_CHUNK ? FB_WRITE_CHUNK : len;
        if (chunk > 1 && (chunk & 63) == 0)
            chunk--;
        int n = write_fn(p, chunk, 5000);
        if (n <= 0)
            return -1;
        p += n;
        len -= n;
    }

    return 0;
}

static void fb_data_header(uint32_t size) {
    static const char hex[] = "0123456789abcdef";
    char buf[12];

    buf[0] = 'D';
    buf[1] = 'A';
    buf[2] = 'T';
    buf[3] = 'A';
    for (int i = 0; i < 8; i++)
        buf[4 + i] = hex[(size >> (28 - i * 4)) & 0xf];

    fb_raw_write(buf, sizeof(buf));
}

void cmd_r0rt1z2(const char *arg, void *data, unsigned int sz) {
    video_printf("r0rt1z2 was here...\n");
    fastboot_info("pwned by r0rt1z2");
    fastboot_okay("");
}

// LK does not keep the pstore reservation mapped, but the preloader's KEDUMP
// code reads the previous boot's ramoops image from the `expdb` partition
// (offset 0x3000, 0xE0000 bytes).  Use the same partition layer and stream it
// back in page-sized pieces through a heap bounce buffer.
static uint32_t read_expdb_pstore(void *handle, void *buf, uint32_t size) {
    int (*read_fn)(void *, void *, uint64_t, size_t) =
        (int (*)(void *, void *, uint64_t, size_t))PARTITION_READ_ADDR;

    for (uint32_t off = 0; off < size; off += FB_WRITE_CHUNK) {
        uint32_t n = size - off < FB_WRITE_CHUNK ? size - off : FB_WRITE_CHUNK;
        int ret = read_fn(handle, buf, EXPDB_PSTORE_OFFSET + off, n);

        if (ret < 0) {
            // Keep the declared container length intact even if one chunk
            // cannot be read; the host sees a zero-filled hole instead of a
            // truncated file.
            for (uint32_t i = 0; i < n; i++)
                ((uint8_t *)buf)[i] = 0;
        }
        if (fb_raw_write(buf, n))
            return off;
    }

    return size;
}

void cmd_upload(const char *arg, void *data, unsigned int sz) {
    uint8_t *log_hdr = ((void *(*)(void))PL_LOG_HDR_ADDR)();
    uint8_t *log_data = ((void *(*)(void))PL_LOG_DATA_ADDR)();
    uint32_t log_size = 0;
    void *pstore_handle = ((void *(*)(const char *))PARTITION_OPEN_ADDR)("expdb");
    void *pstore_buf = ((void *(*)(size_t, size_t))MEMALIGN_ADDR)(FB_WRITE_CHUNK,
                                                                  FB_WRITE_CHUNK);
    uint32_t pstore_size = (pstore_handle && pstore_buf) ? EXPDB_PSTORE_SIZE : 0;
    uint32_t pstore_crc = 0;
    struct logdump_header hdr;

    if (pstore_size) {
        int (*read_fn)(void *, void *, uint64_t, size_t) =
            (int (*)(void *, void *, uint64_t, size_t))PARTITION_READ_ADDR;
        uint32_t crc[2];

        // KEDUMP stores a CRC32 of the pstore blob at 0xE3000.  Include it in
        // the container so the host can verify a complete, uncorrupted dump.
        // The partition read returns 0 (or a non-negative count) on success.
        if (read_fn(pstore_handle, crc, EXPDB_PSTORE_CRC_OFFSET, sizeof(crc)) >= 0)
            pstore_crc = crc[0];
    }

    if (log_hdr) {
        uint64_t total = (uint64_t)*(volatile uint32_t *)(log_hdr + 60) +
                         *(volatile uint32_t *)(log_hdr + 64) +
                         *(volatile uint32_t *)(log_hdr + 76);
        // The stock dump loop reads exactly total/20 records of 20 bytes.
        total -= total % 20;
        if (total > LOG_STORE_SIZE)
            total = LOG_STORE_SIZE;
        if (log_data && total >= 20)
            log_size = (uint32_t)total;
    }

    hdr.magic = LOGDUMP_MAGIC;
    hdr.log_va = (uint64_t)log_data;
    hdr.log_size = log_size;
    hdr.pstore_size = pstore_size;
    hdr.pstore_va = 0;
    hdr.pstore_crc = pstore_crc;
    hdr.hdr_size = sizeof(hdr);

    fb_data_header(sizeof(hdr) + log_size + pstore_size);
    fb_raw_write(&hdr, sizeof(hdr));
    if (log_size)
        fb_raw_write(log_data, log_size);
    if (pstore_size)
        read_expdb_pstore(pstore_handle, pstore_buf, pstore_size);

    if (pstore_handle)
        ((void (*)(void *))PARTITION_CLOSE_ADDR)(pstore_handle);
    if (pstore_buf)
        ((void (*)(void *))FREE_ADDR)(pstore_buf);

    // Go through the stock responder so the fastboot state global is moved to
    // "response sent"; a bare "OKAY" packet leaves the next command out of
    // sync and makes the dispatcher emit a stale FAIL.
    fastboot_okay("");
}

__attribute__((section(".text.main"))) void main(void) {
    // This payload executes right before LK notifies the system to enter
    // fastboot mode. This is the perfect spot to register custom fastboot
    // commands that will be available during the fastboot session.
    fastboot_register("oem r0rt1z2", cmd_r0rt1z2, true, false);
    fastboot_register("oem bldr_spoof", cmd_bldr_spoof, true, false);
    fastboot_register("upload", cmd_upload, true, false);
    publish_spoofing();
    notify_enter_fastboot();
}
