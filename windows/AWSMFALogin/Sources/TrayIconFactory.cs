using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Windows.Resources;

namespace AWSMFALogin.Sources;

/// <summary>
/// Builds the tray icon at runtime from the embedded PNG and renders the small status glyphs that
/// appear next to each profile in the menu.
/// </summary>
internal static class TrayIconFactory
{
    /// <summary>
    /// Load the embedded PNG and turn it into a tray-sized <see cref="Icon"/>.
    /// <para>
    /// When <paramref name="signedInCount"/> is non-negative the icon gets an overlay badge:
    /// <list type="bullet">
    ///   <item>0 → amber warning triangle in the bottom-right corner</item>
    ///   <item>1–9 → green circle with the digit</item>
    ///   <item>≥10 → green circle with "9+"</item>
    /// </list>
    /// Pass -1 to skip the badge entirely.
    /// </para>
    /// Caller owns the returned icon.
    /// </summary>
    public static Icon CreateTrayIcon(int signedInCount = -1)
    {
        try
        {
            using var stream = LoadIconStream();
            if (stream is null) return SystemIcons.Application;
            using var src = (Bitmap)Image.FromStream(stream);
            using var resized = ResizeIconBitmap(src, 32);
            if (signedInCount >= 0)
            {
                if (signedInCount == 0)
                    DrawWarningBadge(resized);
                else
                    DrawCountBadge(resized, signedInCount);
            }
            var hIcon = resized.GetHicon();
            try
            {
                using var temp = Icon.FromHandle(hIcon);
                using var ms = new MemoryStream();
                temp.Save(ms);
                ms.Position = 0;
                return new Icon(ms);
            }
            finally
            {
                NativeMethods.DestroyIcon(hIcon);
            }
        }
        catch
        {
            return SystemIcons.Application;
        }
    }

    /// <summary>
    /// Overlay an amber warning triangle in the bottom-right corner when no profiles are signed in.
    /// The triangle uses a thick black outline that doubles as the glyph's stroke, so it reads
    /// clearly even over the colourful shield/key art underneath.
    /// </summary>
    private static void DrawWarningBadge(Bitmap canvas)
    {
        const int badgeSize = 16;
        var ox = canvas.Width - badgeSize;
        var oy = canvas.Height - badgeSize;

        using var g = Graphics.FromImage(canvas);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;

        // Triangle vertices — equilateral, pointing upward, inset 1px from the badge area.
        float cx = ox + badgeSize / 2f;
        float top = oy + 1f;
        float bottom = oy + badgeSize - 1f;
        float halfBase = (badgeSize - 2f) / 2f;
        var tip = new PointF(cx, top);
        var bl  = new PointF(cx - halfBase, bottom);
        var br  = new PointF(cx + halfBase, bottom);
        var pts = new[] { tip, bl, br };

        // Dark outline first so the amber fill has a crisp, legible edge.
        using (var outlinePen = new Pen(Color.FromArgb(200, Color.Black), 1.5f)
               { LineJoin = LineJoin.Round })
        {
            g.DrawPolygon(outlinePen, pts);
        }
        using (var fill = new SolidBrush(Color.FromArgb(255, 180, 0)))
        {
            g.FillPolygon(fill, pts);
        }

        // Exclamation mark: vertical bar + dot, drawn in near-black for maximum contrast.
        using var markBrush = new SolidBrush(Color.FromArgb(30, 20, 0));
        float markX = cx - 1f;
        float barTop = top + (bottom - top) * 0.22f;
        float barBot = top + (bottom - top) * 0.60f;
        float dotY   = top + (bottom - top) * 0.70f;
        float barW   = 2f;
        float dotD   = 2f;
        g.FillRectangle(markBrush, markX, barTop, barW, barBot - barTop);
        g.FillEllipse(markBrush, markX, dotY, dotD, dotD);
    }

    /// <summary>
    /// Overlay a green circle with the signed-in count (1–9 or "9+") in the bottom-right corner.
    /// </summary>
    private static void DrawCountBadge(Bitmap canvas, int signedInCount)
    {
        var label = signedInCount >= 10 ? "9+" : signedInCount.ToString();
        var fill = Color.FromArgb(40, 167, 69);

        // Use a fixed-position badge in the bottom-right corner. The shape is a filled circle
        // with a thin white outline so it stays legible on top of the colourful shield art.
        const int badgeSize = 16;
        var x = canvas.Width - badgeSize - 1;
        var y = canvas.Height - badgeSize - 1;

        using var g = Graphics.FromImage(canvas);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;

        using (var outline = new Pen(Color.FromArgb(230, Color.White), 1.5f))
        using (var brush = new SolidBrush(fill))
        {
            g.FillEllipse(brush, x, y, badgeSize, badgeSize);
            g.DrawEllipse(outline, x + 0.5f, y + 0.5f, badgeSize - 1, badgeSize - 1);
        }

        // Pick the largest font size that still fits inside the badge. "9+" is wider than a
        // single digit so we measure and shrink as needed rather than hard-coding a size.
        var rect = new RectangleF(x, y, badgeSize, badgeSize);
        using var format = new StringFormat
        {
            Alignment = StringAlignment.Center,
            LineAlignment = StringAlignment.Center,
        };
        for (float size = 10f; size >= 7f; size -= 0.5f)
        {
            using var font = new Font("Segoe UI", size, FontStyle.Bold, GraphicsUnit.Pixel);
            var measured = g.MeasureString(label, font);
            if (measured.Width <= badgeSize - 2 && measured.Height <= badgeSize - 1)
            {
                using var textBrush = new SolidBrush(Color.White);
                g.DrawString(label, font, textBrush, rect, format);
                return;
            }
        }

        // Fallback if even the smallest size didn't fit (defensive — shouldn't happen for "9+").
        using (var fallbackFont = new Font("Segoe UI", 7f, FontStyle.Bold, GraphicsUnit.Pixel))
        using (var textBrush = new SolidBrush(Color.White))
        {
            g.DrawString(label, fallbackFont, textBrush, rect, format);
        }
    }

    public static Image RenderStatusGlyph(SessionBucket bucket, int size = 16)
    {
        var bmp = new Bitmap(size, size);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            switch (bucket)
            {
                case SessionBucket.Active:
                    using (var brush = new SolidBrush(Color.FromArgb(40, 167, 69)))
                    {
                        g.FillEllipse(brush, 1, 1, size - 2, size - 2);
                    }
                    using (var pen = new Pen(Color.White, 2f))
                    {
                        var p1 = new PointF(size * 0.30f, size * 0.55f);
                        var p2 = new PointF(size * 0.46f, size * 0.72f);
                        var p3 = new PointF(size * 0.74f, size * 0.36f);
                        g.DrawLines(pen, new[] { p1, p2, p3 });
                    }
                    break;
                case SessionBucket.Expired:
                    using (var brush = new SolidBrush(Color.FromArgb(255, 149, 0)))
                    {
                        g.FillEllipse(brush, 1, 1, size - 2, size - 2);
                    }
                    using (var brush = new SolidBrush(Color.White))
                    {
                        var w = Math.Max(1, size / 8);
                        var rect = new RectangleF(size / 2f - w / 2f, size * 0.25f, w, size * 0.35f);
                        g.FillRectangle(brush, rect);
                        g.FillEllipse(brush, size / 2f - w / 2f, size * 0.70f, w, w);
                    }
                    break;
                default:
                    using (var pen = new Pen(Color.FromArgb(140, 140, 140), 1.5f))
                    {
                        g.DrawEllipse(pen, 1, 1, size - 2, size - 2);
                    }
                    break;
            }
        }
        return bmp;
    }

    private static Stream? LoadIconStream()
    {
        try
        {
            var uri = new Uri("pack://application:,,,/AppResources/AppIconSource.png");
            StreamResourceInfo? info = System.Windows.Application.GetResourceStream(uri);
            return info?.Stream;
        }
        catch
        {
            // Fallback: load from disk next to the executable. AppContext.BaseDirectory works
            // for both normal and single-file publishes (unlike Assembly.Location).
            var baseDir = AppContext.BaseDirectory;
            var path = Path.Combine(baseDir, "AppResources", "AppIconSource.png");
            return File.Exists(path) ? File.OpenRead(path) : null;
        }
    }

    private static Bitmap ResizeIconBitmap(Bitmap source, int size)
    {
        var dst = new Bitmap(size, size);
        using var g = Graphics.FromImage(dst);
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.SmoothingMode = SmoothingMode.HighQuality;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.CompositingQuality = CompositingQuality.HighQuality;
        g.DrawImage(source, new Rectangle(0, 0, size, size));
        return dst;
    }

    private static class NativeMethods
    {
        [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        public static extern bool DestroyIcon(IntPtr hIcon);
    }
}
