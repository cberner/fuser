// EXPERIMENT ONLY: triggers macOS-only file system operations
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <time.h>
#include <unistd.h>

int exchangedata(const char *, const char *, unsigned int);

static int report(const char *what, int ret) {
    if (ret == 0) {
        printf("%s: ok\n", what);
    } else {
        printf("%s: failed: %s (errno %d)\n", what, strerror(errno), errno);
    }
    return ret == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: probe setvolname|exchange|getx|setcrtime path [arg]\n");
        return 2;
    }
    const char *cmd = argv[1];
    const char *path = argv[2];
    if (strcmp(cmd, "setvolname") == 0) {
        struct attrlist list = {0};
        list.bitmapcount = ATTR_BIT_MAP_COUNT;
        list.volattr = ATTR_VOL_INFO | ATTR_VOL_NAME;
        char buf[512];
        attrreference_t *ref = (attrreference_t *)buf;
        size_t len = strlen(argv[3]) + 1;
        ref->attr_dataoffset = sizeof(attrreference_t);
        ref->attr_length = (u_int32_t)len;
        memcpy(buf + sizeof(attrreference_t), argv[3], len);
        return report("setattrlist ATTR_VOL_NAME",
                      setattrlist(path, &list, buf, sizeof(attrreference_t) + len, 0));
    }
    if (strcmp(cmd, "exchange") == 0) {
        return report("exchangedata", exchangedata(path, argv[3], 0));
    }
    if (strcmp(cmd, "getx") == 0) {
        struct attrlist list = {0};
        list.bitmapcount = ATTR_BIT_MAP_COUNT;
        list.commonattr = ATTR_CMN_CRTIME | ATTR_CMN_BKUPTIME;
        struct {
            u_int32_t length;
            struct timespec crtime;
            struct timespec bkuptime;
        } __attribute__((packed)) out;
        int ret = getattrlist(path, &list, &out, sizeof(out), 0);
        if (ret == 0) {
            printf("getattrlist crtime %ld bkuptime %ld\n", (long)out.crtime.tv_sec,
                   (long)out.bkuptime.tv_sec);
        }
        return report("getattrlist CRTIME|BKUPTIME", ret);
    }
    if (strcmp(cmd, "setcrtime") == 0) {
        struct attrlist list = {0};
        list.bitmapcount = ATTR_BIT_MAP_COUNT;
        list.commonattr = ATTR_CMN_CRTIME;
        struct timespec crtime = {atol(argv[3]), 0};
        return report("setattrlist ATTR_CMN_CRTIME",
                      setattrlist(path, &list, &crtime, sizeof(crtime), 0));
    }
    fprintf(stderr, "unknown command %s\n", cmd);
    return 2;
}
