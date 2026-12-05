
#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#error "This program requires O_NOFOLLOW support"
#endif

#define MAX_FILE_SIZE (1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (size_t i = 0; i < 256; i++)
    {
        if (freq[i] > 0)
        {
            double p = (double)freq[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        close(fd);
        return -1;
    }

    uint8_t *buffer = malloc(MAX_FILE_SIZE);

    if (buffer == NULL)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE)
    {
        ssize_t n = read(fd, buffer + total, MAX_FILE_SIZE - total);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;

            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0)
    {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    return entropy >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    struct stat st;

    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;

    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

    if (fd < 0)
        return 0;

    DIR *directory = fdopendir(fd);

    if (directory == NULL)
    {
        close(fd);
        return 0;
    }

    char *base = realpath(dir, NULL);

    if (base == NULL)
    {
        closedir(directory);
        return 0;
    }

    size_t count = 0;
    size_t base_len = strlen(base);

    struct dirent *entry;

    while (count < max && (entry = readdir(directory)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(entry->d_name);
        int needs_slash = base_len > 0 && base[base_len - 1] != '/';

        if (base_len > SIZE_MAX - name_len - 2)
            continue;

        size_t path_len = base_len + name_len + needs_slash + 1;

        char *full_path = malloc(path_len);

        if (full_path == NULL)
            continue;

        memcpy(full_path, base, base_len);

        size_t pos = base_len;

        if (needs_slash)
            full_path[pos++] = '/';

        memcpy(full_path + pos, entry->d_name, name_len + 1);

        struct stat file_stat;

        if (lstat(full_path, &file_stat) != 0 ||
            !S_ISREG(file_stat.st_mode))
        {
            free(full_path);
            continue;
        }

        if (looks_encrypted(full_path, threshold) == 1)
        {
            flagged[count] = full_path;
            count++;
        }
        else
        {
            free(full_path);
        }
    }

    free(base);
    closedir(directory);

    return count;
}
