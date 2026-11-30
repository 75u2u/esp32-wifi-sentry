/* rssi.c -- 受信した電波の強さ(RSSI)の平均を出す(練習用のプログラム) */
#include <stdio.h>

#define N 4

int average_rssi(const int *samples) {
    int count = 0;
    int rssi_sum;

    for (int i = 0; i < N; i++) {
        rssi_sum += samples[i];
        count++;
    }
    return rssi_sum / count;
}

int main(void) {
    int samples[N] = {-40, -52, -47, -61};

    printf("average = %d dBm\n", average_rssi(samples));
    return 0;
}
