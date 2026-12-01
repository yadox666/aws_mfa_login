using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.Windows.Resources;

namespace AWSMFALogin.Sources;

/// <summary>
/// Builds the tray icon at runtime and renders the small status glyphs that appear next to
/// each profile in the menu.
/// <para>
/// The tray icon is produced as a <b>multi-resolution</b> icon (16/20/24/32/48 px). Windows
/// picks the frame that matches the current notification-area size / DPI, so it never has to
/// downscale a single large frame — which is what previously turned the count into an
/// unreadable smudge at 100 % DPI (where the tray shows icons at 16 px).
/// </para>
/// <para>
/// When a count is supplied the icon uses a <b>number-forward</b> design: a solid, rounded
/// "chip" filling the cell with a large bold numeral. At 16 px a detailed shield/key drawing
/// plus a corner badge is illegible; a single big digit on a saturated background is not.
/// </para>
/// </summary>
internal static class TrayIconFactory
{
    /// <summary>Frame sizes packed into the multi-resolution tray icon.</summary>
    private static readonly int[] IconSizes = { 16, 20, 24, 32, 48 };

    // Signed-in (green) and warning (amber) palettes. Fill / border / ink are tuned for
    // legibility on both light and dark taskbars.
    private static readonly Color GreenFill = Color.FromArgb(40, 167, 69);
    private static readonly Color GreenBorder = Color.FromArgb(26, 122, 51);
    private static readonly Color AmberFill = Color.FromArgb(255, 176, 0);
    private static readonly Color AmberBorder = Color.FromArgb(198, 132, 0);
    private static readonly Color AmberInk = Color.FromArgb(35, 24, 0);

    /// <summary>
    /// Build the tray <see cref="Icon"/>.
    /// <list type="bullet">
    ///   <item><c>-1</c> → plain app art (no status), used only as a neutral fallback.</item>
    ///   <item><c>0</c> → amber chip with "!" (attention: nothing signed in).</item>
    ///   <item><c>1–9</c> → green chip with the digit.</item>
    ///   <item><c>≥10</c> → green chip with "9+".</item>
    /// </list>
    /// Caller owns the returned icon.
    /// </summary>
    public static Icon CreateTrayIcon(int signedInCount = -1)
    {
        try
        {
            var frames = new List<(int size, byte[] png)>(IconSizes.Length);
            foreach (var size in IconSizes)
            {
                using var frame = signedInCount < 0
                    ? RenderBaseArt(size)
                    : RenderStatusChip(size, signedInCount);
                using var ms = new MemoryStream();
                frame.Save(ms, ImageFormat.Png);
                frames.Add((size, ms.ToArray()));
            }
            return IconFromPngFrames(frames);
        }
        catch
        {
            return SystemIcons.Application;
        }
    }

    /// <summary>
    /// Draw the number-forward status chip at exactly <paramref name="size"/> px: a rounded
    /// square filled with the state colour, a 1 px contrasting border, and the largest bold
    /// numeral (or "!" / "9+") that fits. Rendered natively per size — never downscaled.
    /// </summary>
    private static Bitmap RenderStatusChip(int size, int count)
    {
        var bmp = new Bitmap(size, size);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
        g.Clear(Color.Transparent);

        var warn = count == 0;
        var fill = warn ? AmberFill : GreenFill;
        var border = warn ? AmberBorder : GreenBorder;
        var ink = warn ? AmberInk : Color.White;

        // Small inset so the chip has a hairline of transparency around it (keeps it from
        // merging with same-coloured taskbar regions). Scales gently with size.
        var inset = Math.Max(0.75f, size / 16f * 0.75f);
        var rect = new RectangleF(inset, inset, size - 2f * inset, size - 2f * inset);
        var radius = rect.Width * 0.26f;

        using (var path = RoundedRect(rect, radius))
        {
            using var fillBrush = new SolidBrush(fill);
            g.FillPath(fillBrush, path);
            using var pen = new Pen(border, Math.Max(1f, size / 24f));
            g.DrawPath(pen, path);
        }

        var label = warn
            ? "!"
            : (count >= 10 ? "9+" : count.ToString(CultureInfo.InvariantCulture));
        DrawFittedText(g, label, rect, ink);
        return bmp;
    }

    /// <summary>
    /// Draw <paramref name="text"/> centred in <paramref name="area"/> at the largest bold
    /// Segoe UI size that fits (with a little padding). "9+" is wider than a single digit, so
    /// we measure and shrink rather than hard-coding a size.
    /// </summary>
    private static void DrawFittedText(Graphics g, string text, RectangleF area, Color color)
    {
        using var format = new StringFormat
        {
            Alignment = StringAlignment.Center,
            LineAlignment = StringAlignment.Center,
            FormatFlags = StringFormatFlags.NoWrap,
        };

        var maxW = area.Width * 0.86f;
        var maxH = area.Height * 0.94f;
        for (var px = area.Height; px >= 5f; px -= 0.5f)
        {
            using var font = new Font("Segoe UI", px, FontStyle.Bold, GraphicsUnit.Pixel);
            var measured = g.MeasureString(text, font);
            if (measured.Width <= maxW && measured.Height <= maxH)
            {
                using var brush = new SolidBrush(color);
                g.DrawString(text, font, brush, area, format);
                return;
            }
        }

        using (var fallback = new Font("Segoe UI", 5f, FontStyle.Bold, GraphicsUnit.Pixel))
        using (var brush = new SolidBrush(color))
        {
            g.DrawString(text, fallback, brush, area, format);
        }
    }

    /// <summary>Rounded-rectangle path; degrades to a plain rectangle when the radius is ≤ 0.</summary>
    private static GraphicsPath RoundedRect(RectangleF r, float radius)
    {
        var path = new GraphicsPath();
        var d = radius * 2f;
        if (d <= 0f)
        {
            path.AddRectangle(r);
            return path;
        }
        path.AddArc(r.X, r.Y, d, d, 180f, 90f);
        path.AddArc(r.Right - d, r.Y, d, d, 270f, 90f);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0f, 90f);
        path.AddArc(r.X, r.Bottom - d, d, d, 90f, 90f);
        path.CloseFigure();
        return path;
    }

    /// <summary>Render the plain app art at <paramref name="size"/> px (neutral, no status).</summary>
    private static Bitmap RenderBaseArt(int size)
    {
        using var stream = LoadIconStream();
        if (stream is not null)
        {
            using var src = (Bitmap)Image.FromStream(stream);
            return ResizeIconBitmap(src, size);
        }
        // No art available — fall back to a neutral green chip so we still show something.
        return RenderStatusChip(size, 1);
    }

    /// <summary>
    /// Assemble a Windows <c>.ico</c> containing one PNG-compressed frame per size and return
    /// it as an <see cref="Icon"/>. PNG frames are supported by the Windows 10/11 shell (our
    /// target) and keep the encoder trivial. The icon is cloned so it stays valid after the
    /// backing stream is disposed.
    /// </summary>
    private static Icon IconFromPngFrames(IReadOnlyList<(int size, byte[] png)> frames)
    {
        using var ms = new MemoryStream();
        using (var w = new BinaryWriter(ms, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            w.Write((short)0);              // reserved
            w.Write((short)1);              // type: 1 = icon
            w.Write((short)frames.Count);   // image count

            var offset = 6 + 16 * frames.Count;
            foreach (var (size, png) in frames)
            {
                w.Write((byte)(size >= 256 ? 0 : size)); // width  (0 means 256)
                w.Write((byte)(size >= 256 ? 0 : size)); // height (0 means 256)
                w.Write((byte)0);           // palette count
                w.Write((byte)0);           // reserved
                w.Write((short)1);          // colour planes
                w.Write((short)32);         // bits per pixel
                w.Write(png.Length);        // bytes in resource
                w.Write(offset);            // offset from start of file
                offset += png.Length;
            }
            foreach (var (_, png) in frames)
            {
                w.Write(png);
            }
        }

        ms.Position = 0;
        using var loaded = new Icon(ms);
        return (Icon)loaded.Clone();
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
}
