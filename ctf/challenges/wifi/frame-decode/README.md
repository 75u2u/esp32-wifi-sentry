# 1フレームを手で読む (wifi・中級, 75pt)

配布: `dist/frame.hex`

FC=0xC0 → type 0 / subtype 12 = Deauth。ヘッダ24B直後の u16(LE)= Reason Code = 7。
フラグ `FLAG{7}`。
