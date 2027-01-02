#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InitialBundlePath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    throw 'WPF requires STA mode. Run: powershell.exe -STA -File .\Gui.ps1'
}

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$kitRoot = $PSScriptRoot
$corePath = Join-Path -Path $kitRoot -ChildPath 'src\Core.psm1'
$collectScript = Join-Path -Path $kitRoot -ChildPath 'Attest.ps1'
$verifyScript = Join-Path -Path $kitRoot -ChildPath 'Verify.ps1'

Import-Module -Name $corePath -Force

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
$isElevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$operatorName = if ($env:USERDOMAIN) { "$($env:USERDOMAIN)\$($env:USERNAME)" } else { $env:USERNAME }

$script:ThemeOrder = @('Plain', 'Graphite', 'Sage')
$script:Themes = @{
    Plain = @{
        IsDark                = $false
        BrushWindowBg         = '#F0F0F0'
        BrushSurfaceBg        = '#FFFFFF'
        BrushInputBg          = '#FFFFFF'
        BrushReadOnlyBg       = '#F7F7F7'
        BrushAltRowBg         = '#F9F9F9'
        BrushHeaderBg         = '#F0F0F0'
        BrushTabInactiveBg    = '#E6E6E6'
        BrushBorder           = '#CCCCCC'
        BrushGridLine         = '#E5E5E5'
        BrushText             = '#1A1A1A'
        BrushTextMuted        = '#666666'
        BrushTextHint         = '#999999'
        BrushHeading          = '#1A1A1A'
        BrushAccent           = '#262626'
        BrushAccentHover      = '#3A3A3A'
        BrushAccentBorder     = '#1A1A1A'
        BrushAccentText       = '#FFFFFF'
        BrushButtonBg         = '#F5F5F5'
        BrushButtonHoverBg    = '#E8E8E8'
        BrushButtonDisabledBg = '#F2F2F2'
        BrushStatusBarBg      = '#EBEBEB'
        BrushWarnBg           = '#FFFBEB'
        BrushWarnBorder       = '#D97706'
        BrushWarnText         = '#78350F'
        BrushOkBg             = '#ECFDF5'
        BrushOkBorder         = '#16A34A'
        BrushOkText           = '#14532D'
        BrushErrBg            = '#FEF2F2'
        BrushErrBorder        = '#DC2626'
        BrushErrText          = '#7F1D1D'
        BrushSelectBg         = '#DBEAFE'
        BrushSelectText       = '#1A1A1A'
    }
    Graphite = @{
        IsDark                = $true
        BrushWindowBg         = '#161616'
        BrushSurfaceBg        = '#1C1C1C'
        BrushInputBg          = '#171717'
        BrushReadOnlyBg       = '#191919'
        BrushAltRowBg         = '#222222'
        BrushHeaderBg         = '#262626'
        BrushTabInactiveBg    = '#181818'
        BrushBorder           = '#383838'
        BrushGridLine         = '#2B2B2B'
        BrushText             = '#DEDEDE'
        BrushTextMuted        = '#8F8F8F'
        BrushTextHint         = '#6A6A6A'
        BrushHeading          = '#DB8650'
        BrushAccent           = '#C9753E'
        BrushAccentHover      = '#DB8650'
        BrushAccentBorder     = '#E39360'
        BrushAccentText       = '#141414'
        BrushButtonBg         = '#242424'
        BrushButtonHoverBg    = '#2F2F2F'
        BrushButtonDisabledBg = '#1C1C1C'
        BrushStatusBarBg      = '#121212'
        BrushWarnBg           = '#261E14'
        BrushWarnBorder       = '#B5833E'
        BrushWarnText         = '#F2DFC2'
        BrushOkBg             = '#17281E'
        BrushOkBorder         = '#4F9E6B'
        BrushOkText           = '#D4F2DE'
        BrushErrBg            = '#2C1718'
        BrushErrBorder        = '#C95A5E'
        BrushErrText          = '#FAD7D9'
        BrushSelectBg         = '#3A281D'
        BrushSelectText       = '#F5E7DA'
    }
    Sage = @{
        IsDark                = $false
        BrushWindowBg         = '#E8ECEA'
        BrushSurfaceBg        = '#F6F5F2'
        BrushInputBg          = '#FFFFFF'
        BrushReadOnlyBg       = '#F0EFEA'
        BrushAltRowBg         = '#F0F2F0'
        BrushHeaderBg         = '#DFE6E3'
        BrushTabInactiveBg    = '#DCE3E0'
        BrushBorder           = '#C2BFA8'
        BrushGridLine         = '#DCE0DC'
        BrushText             = '#2E332F'
        BrushTextMuted        = '#56615E'
        BrushTextHint         = '#828C88'
        BrushHeading          = '#3E6E5E'
        BrushAccent           = '#C94458'
        BrushAccentHover      = '#B3394C'
        BrushAccentBorder     = '#A83547'
        BrushAccentText       = '#FAF8F5'
        BrushButtonBg         = '#F2F2EE'
        BrushButtonHoverBg    = '#E5E7E3'
        BrushButtonDisabledBg = '#ECECE8'
        BrushStatusBarBg      = '#DDE4E1'
        BrushWarnBg           = '#F7EFE0'
        BrushWarnBorder       = '#C2A66E'
        BrushWarnText         = '#5C4518'
        BrushOkBg             = '#E4F2EB'
        BrushOkBorder         = '#417262'
        BrushOkText           = '#23473C'
        BrushErrBg            = '#F7E6E8'
        BrushErrBorder        = '#990000'
        BrushErrText          = '#800000'
        BrushSelectBg         = '#EBD9DC'
        BrushSelectText       = '#2E332F'
    }
}

$script:CurrentTheme = 'Plain'
$script:BrushConverter = [System.Windows.Media.BrushConverter]::new()

if (-not ('AttestGui.DwmNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace AttestGui {
    public static class DwmNative {
        [DllImport("dwmapi.dll", PreserveSig = true)]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    }
}
'@
}

function Set-WindowDarkTitleBar {
    param(
        [System.Windows.Window]$TargetWindow,
        [bool]$Enabled
    )

    $hwnd = [System.Windows.Interop.WindowInteropHelper]::new($TargetWindow).Handle
    if ($hwnd -eq [IntPtr]::Zero) { return }
    $flag = if ($Enabled) { 1 } else { 0 }
    [void][AttestGui.DwmNative]::DwmSetWindowAttribute($hwnd, 20, [ref]$flag, 4)
}

function Apply-ThemeResources {
    param(
        [System.Windows.Window]$TargetWindow,
        [string]$ThemeName
    )

    $palette = $script:Themes[$ThemeName]
    foreach ($key in $palette.Keys) {
        if ($key -eq 'IsDark') { continue }
        $TargetWindow.Resources[$key] = $script:BrushConverter.ConvertFromString($palette[$key])
    }
    $TargetWindow.Resources[[System.Windows.SystemColors]::WindowBrushKey] = $TargetWindow.Resources['BrushInputBg']
    $TargetWindow.Resources[[System.Windows.SystemColors]::ControlBrushKey] = $TargetWindow.Resources['BrushButtonBg']
    $TargetWindow.Resources[[System.Windows.SystemColors]::WindowTextBrushKey] = $TargetWindow.Resources['BrushText']
    $TargetWindow.Resources[[System.Windows.SystemColors]::ControlTextBrushKey] = $TargetWindow.Resources['BrushText']
    Set-WindowDarkTitleBar -TargetWindow $TargetWindow -Enabled ([bool]$palette['IsDark'])
}

function New-AppWindowIcon {
    $bmp = New-Object System.Drawing.Bitmap(32, 32)
    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
    $ms = New-Object System.IO.MemoryStream
    try {
        $gfx.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $gfx.Clear([System.Drawing.Color]::Transparent)

        $bgBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(24, 28, 28))
        $accentBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(201, 68, 88))
        $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(237, 230, 220), 2.1)
        try {
            $gfx.FillRectangle($bgBrush, 2, 2, 28, 28)
            $gfx.FillRectangle($accentBrush, 2, 2, 28, 5)
            $gfx.DrawLine($pen, 8, 13, 24, 13)
            $gfx.DrawLine($pen, 8, 19, 24, 19)
            $gfx.DrawLine($pen, 8, 25, 18, 25)
        }
        finally {
            $pen.Dispose()
            $accentBrush.Dispose()
            $bgBrush.Dispose()
        }

        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $ms.Position = 0

        $decoder = [System.Windows.Media.Imaging.PngBitmapDecoder]::new(
            $ms,
            [System.Windows.Media.Imaging.BitmapCreateOptions]::PreservePixelFormat,
            [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad
        )
        return $decoder.Frames[0]
    }
    finally {
        $ms.Dispose()
        $gfx.Dispose()
        $bmp.Dispose()
    }
}

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        xmlns:sys="clr-namespace:System;assembly=mscorlib"
        Title="Attest"
        Width="990" Height="740" MinWidth="860" MinHeight="620"
        WindowStartupLocation="CenterScreen"
        Background="{DynamicResource BrushWindowBg}"
        Foreground="{DynamicResource BrushText}"
        FontFamily="Segoe UI" FontSize="12">
    <Window.Resources>
        <x:Array x:Key="FindingStatusOptions" Type="sys:String">
            <sys:String>Open</sys:String>
            <sys:String>In Review</sys:String>
            <sys:String>Accepted</sys:String>
            <sys:String>Closed</sys:String>
            <sys:String>False Positive</sys:String>
        </x:Array>
        <SolidColorBrush x:Key="BrushWindowBg" Color="#F0F0F0"/>
        <SolidColorBrush x:Key="BrushSurfaceBg" Color="#F6F5F2"/>
        <SolidColorBrush x:Key="BrushInputBg" Color="#FFFFFF"/>
        <SolidColorBrush x:Key="BrushReadOnlyBg" Color="#F0EFEA"/>
        <SolidColorBrush x:Key="BrushAltRowBg" Color="#F0F2F0"/>
        <SolidColorBrush x:Key="BrushHeaderBg" Color="#DFE6E3"/>
        <SolidColorBrush x:Key="BrushTabInactiveBg" Color="#DCE3E0"/>
        <SolidColorBrush x:Key="BrushBorder" Color="#C2BFA8"/>
        <SolidColorBrush x:Key="BrushGridLine" Color="#DCE0DC"/>
        <SolidColorBrush x:Key="BrushText" Color="#2E332F"/>
        <SolidColorBrush x:Key="BrushTextMuted" Color="#56615E"/>
        <SolidColorBrush x:Key="BrushTextHint" Color="#828C88"/>
        <SolidColorBrush x:Key="BrushHeading" Color="#3E6E5E"/>
        <SolidColorBrush x:Key="BrushAccent" Color="#262626"/>
        <SolidColorBrush x:Key="BrushAccentHover" Color="#3A3A3A"/>
        <SolidColorBrush x:Key="BrushAccentBorder" Color="#1A1A1A"/>
        <SolidColorBrush x:Key="BrushAccentText" Color="#FFFFFF"/>
        <SolidColorBrush x:Key="BrushButtonBg" Color="#F2F2EE"/>
        <SolidColorBrush x:Key="BrushButtonHoverBg" Color="#E5E7E3"/>
        <SolidColorBrush x:Key="BrushButtonDisabledBg" Color="#ECECE8"/>
        <SolidColorBrush x:Key="BrushStatusBarBg" Color="#DDE4E1"/>
        <SolidColorBrush x:Key="BrushWarnBg" Color="#F7EFE0"/>
        <SolidColorBrush x:Key="BrushWarnBorder" Color="#C2A66E"/>
        <SolidColorBrush x:Key="BrushWarnText" Color="#5C4518"/>
        <SolidColorBrush x:Key="BrushOkBg" Color="#E4F2EB"/>
        <SolidColorBrush x:Key="BrushOkBorder" Color="#417262"/>
        <SolidColorBrush x:Key="BrushOkText" Color="#23473C"/>
        <SolidColorBrush x:Key="BrushErrBg" Color="#F7E6E8"/>
        <SolidColorBrush x:Key="BrushErrBorder" Color="#990000"/>
        <SolidColorBrush x:Key="BrushErrText" Color="#800000"/>
        <SolidColorBrush x:Key="BrushSelectBg" Color="#EBD9DC"/>
        <SolidColorBrush x:Key="BrushSelectText" Color="#2E332F"/>

        <Style TargetType="Button">
            <Setter Property="Padding" Value="11,4"/>
            <Setter Property="Background" Value="{DynamicResource BrushButtonBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border Name="BtnBorder" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" Padding="{TemplateBinding Padding}" CornerRadius="2">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="BtnBorder" Property="Background" Value="{DynamicResource BrushButtonHoverBg}"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="BtnBorder" Property="Background" Value="{DynamicResource BrushButtonDisabledBg}"/>
                                <Setter Property="Foreground" Value="{DynamicResource BrushTextHint}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="{DynamicResource BrushAccent}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushAccentText}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushAccentBorder}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border Name="BtnBorder" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" Padding="{TemplateBinding Padding}" CornerRadius="2">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="BtnBorder" Property="Background" Value="{DynamicResource BrushAccentHover}"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="BtnBorder" Property="Opacity" Value="0.5"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style x:Key="SmallButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Padding" Value="8,3"/>
            <Setter Property="MinWidth" Value="56"/>
            <Setter Property="FontSize" Value="11.5"/>
        </Style>
        <Style x:Key="SectionHeading" TargetType="TextBlock">
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushHeading}"/>
            <Setter Property="Margin" Value="0,0,0,7"/>
        </Style>
        <Style TargetType="TextBox">
            <Setter Property="Padding" Value="6,4"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Background" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="CaretBrush" Value="{DynamicResource BrushText}"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Style.Triggers>
                <Trigger Property="IsReadOnly" Value="True">
                    <Setter Property="Background" Value="{DynamicResource BrushReadOnlyBg}"/>
                </Trigger>
            </Style.Triggers>
        </Style>
        <Style TargetType="CheckBox">
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
        </Style>
        <Style TargetType="Expander">
            <Setter Property="Foreground" Value="{DynamicResource BrushHeading}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
        </Style>
        <Style TargetType="DatePicker">
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="Background" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
        </Style>
        <Style TargetType="DatePickerTextBox">
            <Setter Property="Background" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="CaretBrush" Value="{DynamicResource BrushText}"/>
        </Style>
        <Style TargetType="TabControl">
            <Setter Property="Background" Value="{DynamicResource BrushSurfaceBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TabControl">
                        <Grid KeyboardNavigation.TabNavigation="Local">
                            <Grid.RowDefinitions>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="*"/>
                            </Grid.RowDefinitions>
                            <TabPanel Grid.Row="0" IsItemsHost="True" Background="Transparent" Panel.ZIndex="1"/>
                            <Border Grid.Row="1" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                    BorderThickness="{TemplateBinding BorderThickness}" Margin="0,-1,0,0"
                                    TextElement.Foreground="{DynamicResource BrushText}">
                                <ContentPresenter ContentSource="SelectedContent"/>
                            </Border>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="TabItem">
            <Setter Property="Foreground" Value="{DynamicResource BrushTextMuted}"/>
            <Setter Property="Background" Value="{DynamicResource BrushTabInactiveBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TabItem">
                        <Border Name="TabBorder" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="1,1,1,0" Padding="13,6" Margin="0,0,2,0">
                            <ContentPresenter ContentSource="Header" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="TabBorder" Property="Background" Value="{DynamicResource BrushSurfaceBg}"/>
                                <Setter Property="Foreground" Value="{DynamicResource BrushHeading}"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="DataGrid">
            <Setter Property="AutoGenerateColumns" Value="False"/>
            <Setter Property="IsReadOnly" Value="True"/>
            <Setter Property="GridLinesVisibility" Value="Horizontal"/>
            <Setter Property="HorizontalGridLinesBrush" Value="{DynamicResource BrushGridLine}"/>
            <Setter Property="HeadersVisibility" Value="Column"/>
            <Setter Property="RowHeaderWidth" Value="0"/>
            <Setter Property="Background" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="RowBackground" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="AlternatingRowBackground" Value="{DynamicResource BrushAltRowBg}"/>
            <Setter Property="CanUserAddRows" Value="False"/>
            <Setter Property="CanUserDeleteRows" Value="False"/>
        </Style>
        <Style TargetType="DataGridColumnHeader">
            <Setter Property="Background" Value="{DynamicResource BrushHeaderBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="8,5"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushGridLine}"/>
            <Setter Property="BorderThickness" Value="0,0,1,1"/>
        </Style>
        <Style TargetType="DataGridCell">
            <Setter Property="Padding" Value="6,4"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Style.Triggers>
                <Trigger Property="IsSelected" Value="True">
                    <Setter Property="Background" Value="{DynamicResource BrushSelectBg}"/>
                    <Setter Property="Foreground" Value="{DynamicResource BrushSelectText}"/>
                </Trigger>
            </Style.Triggers>
        </Style>
    </Window.Resources>

    <DockPanel>
        <Border Name="BdrElevationWarning" DockPanel.Dock="Top" Background="{DynamicResource BrushWarnBg}"
                BorderBrush="{DynamicResource BrushWarnBorder}" BorderThickness="0,0,0,1" Padding="14,7" Visibility="Collapsed">
            <TextBlock Text="Not elevated -- Windows audit policy and the Security event log cannot be read and will be skipped."
                       Foreground="{DynamicResource BrushWarnText}" FontSize="12"/>
        </Border>

        <Border DockPanel.Dock="Bottom" Background="{DynamicResource BrushStatusBarBg}"
                BorderBrush="{DynamicResource BrushBorder}" BorderThickness="0,1,0,0" Padding="12,5">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <TextBlock Name="TxtStatus" Text="Ready" VerticalAlignment="Center" Foreground="{DynamicResource BrushText}"/>
                <ProgressBar Name="PrgBusy" Grid.Column="1" Width="120" Height="10" Margin="12,0" IsIndeterminate="True" Visibility="Collapsed" VerticalAlignment="Center"/>
                <TextBlock Name="TxtHostMeta" Grid.Column="2" FontSize="11" Foreground="{DynamicResource BrushTextMuted}" VerticalAlignment="Center"/>
            </Grid>
        </Border>

        <Grid Margin="12,10,12,10">
            <TabControl Name="MainTabs">

                <TabItem Header="Collect">
                    <Grid Margin="16,14,16,14">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                            <RowDefinition Height="Auto"/>
                        </Grid.RowDefinitions>

                        <TextBlock Text="Parameters" Style="{StaticResource SectionHeading}"/>

                        <Grid Grid.Row="1" Margin="0,0,0,12">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <Grid.RowDefinitions>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="Auto"/>
                            </Grid.RowDefinitions>

                            <TextBlock Text="Output folder" VerticalAlignment="Center" Margin="0,0,12,8"/>
                            <TextBox Name="TxtOutputRoot" Grid.Column="1" Margin="0,0,10,8" FontFamily="Consolas"/>
                            <Button Name="BtnBrowseOutput" Grid.Column="2" Content="Browse..." MinWidth="82" Margin="0,0,4,8"/>

                            <TextBlock Grid.Row="1" Text="Review ref" VerticalAlignment="Center" Margin="0,0,12,8"/>
                            <Grid Grid.Row="1" Grid.Column="1" Grid.ColumnSpan="2" Margin="0,0,4,8">
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="175"/>
                                    <ColumnDefinition Width="Auto"/>
                                    <ColumnDefinition Width="*"/>
                                </Grid.ColumnDefinitions>
                                <TextBox Name="TxtEngagementRef" FontFamily="Consolas"/>
                                <TextBlock Grid.Column="1" Text="Directory domain" VerticalAlignment="Center" Margin="18,0,10,0"/>
                                <Grid Grid.Column="2">
                                    <TextBox Name="TxtDomainName" FontFamily="Consolas"/>
                                    <TextBlock Name="LblDomainHint" Text="optional (uses joined domain)" IsHitTestVisible="False"
                                               Foreground="{DynamicResource BrushTextHint}" VerticalAlignment="Center" Margin="8,0,0,0" FontSize="11.5"/>
                                </Grid>
                            </Grid>

                            <TextBlock Grid.Row="2" Text="Period start" VerticalAlignment="Center" Margin="0,0,12,8"/>
                            <Grid Grid.Row="2" Grid.Column="1" Grid.ColumnSpan="2" Margin="0,0,4,8">
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="175"/>
                                    <ColumnDefinition Width="Auto"/>
                                    <ColumnDefinition Width="175"/>
                                    <ColumnDefinition Width="*"/>
                                </Grid.ColumnDefinitions>
                                <DatePicker Name="DtpPeriodStart"/>
                                <TextBlock Grid.Column="1" Text="Period end" VerticalAlignment="Center" Margin="18,0,10,0"/>
                                <DatePicker Name="DtpPeriodEnd" Grid.Column="2"/>
                                <TextBlock Grid.Column="3" Text="(UTC date range)" Foreground="{DynamicResource BrushTextMuted}" FontSize="11" VerticalAlignment="Center" Margin="10,0,0,0"/>
                            </Grid>

                            <TextBlock Grid.Row="3" Text="Extra admin groups" VerticalAlignment="Center" Margin="0,0,12,8"/>
                            <Grid Grid.Row="3" Grid.Column="1" Grid.ColumnSpan="2" Margin="0,0,4,8">
                                <TextBox Name="TxtExtraGroups"/>
                                <TextBlock Name="LblExtraGroupsHint" Text="optional, comma-separated" IsHitTestVisible="False"
                                           Foreground="{DynamicResource BrushTextHint}" VerticalAlignment="Center" Margin="8,0,0,0" FontSize="11.5"/>
                            </Grid>

                            <TextBlock Grid.Row="4" Text="Sources" VerticalAlignment="Center" Margin="0,2,12,2"/>
                            <StackPanel Grid.Row="4" Grid.Column="1" Grid.ColumnSpan="2" Orientation="Horizontal" Margin="0,2,0,2">
                                <CheckBox Name="ChkAdAccess" Content="Directory" IsChecked="True" Margin="0,0,22,0"
                                          ToolTip="Active Directory users, nested admin groups, and password policies"/>
                                <CheckBox Name="ChkLocalHost" Content="This computer" IsChecked="True" Margin="0,0,22,0"
                                          ToolTip="Local users, local Administrators, password/lockout policy, and Windows audit policy"/>
                                <CheckBox Name="ChkSecEvents" Content="Security log" IsChecked="True" Margin="0,0,22,0"
                                          ToolTip="Account and group changes (Event IDs 1102, 4720, 4722, 4725, 4726, 4728, 4729, 4732, 4733, 4756, 4757)"/>
                                <CheckBox Name="ChkExactLastLogon" Content="Exact last logon" IsChecked="False"
                                          ToolTip="Query non-replicated lastLogon across all reachable domain controllers (avoids the 9-14 day lastLogonTimestamp lag)"/>
                            </StackPanel>
                        </Grid>

                        <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,0,0,14">
                            <Button Name="BtnRunCollection" Content="Run" Style="{StaticResource PrimaryButton}" Padding="20,5" Margin="0,0,8,0"/>
                            <Button Name="BtnOpenBundleDir" Content="Open Folder" IsEnabled="False" Margin="0,0,8,0"/>
                            <Button Name="BtnReviewCollected" Content="Review Results" IsEnabled="False"/>
                        </StackPanel>

                        <Grid Grid.Row="3" Margin="0,0,0,6">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Text="Results" Style="{StaticResource SectionHeading}" Margin="0"/>
                            <TextBlock Name="TxtResultsHint" Grid.Column="1" Text="Click any row to inspect accounts and permissions"
                                       Foreground="{DynamicResource BrushTextMuted}" FontSize="11" VerticalAlignment="Center" Margin="12,1,0,0" Visibility="Collapsed"/>
                        </Grid>

                        <DataGrid Name="GridControlSummary" Grid.Row="4" Margin="0,0,0,12" Cursor="Hand">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Source" Binding="{Binding Source}" Width="140"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="155"/>
                                <DataGridTextColumn Header="Summary" Binding="{Binding Summary}" Width="*"/>
                            </DataGrid.Columns>
                        </DataGrid>

                        <Expander Name="ExpIntegrity" Grid.Row="5" Header="Integrity details" IsExpanded="True">
                            <Grid Margin="0,8,0,2">
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="Auto"/>
                                    <ColumnDefinition Width="*"/>
                                    <ColumnDefinition Width="Auto"/>
                                </Grid.ColumnDefinitions>
                                <Grid.RowDefinitions>
                                    <RowDefinition Height="Auto"/>
                                    <RowDefinition Height="Auto"/>
                                    <RowDefinition Height="Auto"/>
                                    <RowDefinition Height="Auto"/>
                                </Grid.RowDefinitions>

                                <TextBlock Text="Bundle path" FontWeight="Normal" Foreground="{DynamicResource BrushText}" VerticalAlignment="Center" Margin="0,0,8,6"/>
                                <TextBox Name="TxtLastBundlePath" Grid.Column="1" Grid.ColumnSpan="2" IsReadOnly="True" FontFamily="Consolas" Margin="0,0,4,6"/>

                                <TextBlock Grid.Row="1" Text="Manifest SHA-256" FontWeight="Normal" Foreground="{DynamicResource BrushText}" VerticalAlignment="Center" Margin="0,0,8,6"/>
                                <TextBox Name="TxtLastManifestSha" Grid.Row="1" Grid.Column="1" IsReadOnly="True" FontFamily="Consolas" Margin="0,0,8,6"/>
                                <Button Name="BtnCopyManifestHash" Grid.Row="1" Grid.Column="2" Content="Copy" Style="{StaticResource SmallButton}" IsEnabled="False" Margin="0,0,4,6"/>

                                <TextBlock Grid.Row="2" Text="SHA256SUMS" FontWeight="Normal" Foreground="{DynamicResource BrushText}" VerticalAlignment="Center" Margin="0,0,8,6"/>
                                <TextBox Name="TxtLastSumsSha" Grid.Row="2" Grid.Column="1" IsReadOnly="True" FontFamily="Consolas" Margin="0,0,8,6"/>
                                <Button Name="BtnCopySumsHash" Grid.Row="2" Grid.Column="2" Content="Copy" Style="{StaticResource SmallButton}" IsEnabled="False" Margin="0,0,4,6"/>

                                <TextBlock Grid.Row="3" Text="Chain head" FontWeight="Normal" Foreground="{DynamicResource BrushText}" VerticalAlignment="Center" Margin="0,0,8,0"/>
                                <TextBox Name="TxtLastChainHead" Grid.Row="3" Grid.Column="1" IsReadOnly="True" FontFamily="Consolas" Margin="0,0,8,0"/>
                                <Button Name="BtnCopyChainHead" Grid.Row="3" Grid.Column="2" Content="Copy" Style="{StaticResource SmallButton}" IsEnabled="False" Margin="0,0,4,0"/>
                            </Grid>
                        </Expander>
                    </Grid>
                </TabItem>

                <TabItem Header="Review">
                    <Grid Margin="16,14,16,14">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="165"/>
                        </Grid.RowDefinitions>

                        <Grid Grid.Row="0" Margin="0,0,0,10">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Text="Bundle folder" VerticalAlignment="Center" Margin="0,0,12,0"/>
                            <TextBox Name="TxtReviewBundlePath" Grid.Column="1" Margin="0,0,10,0" FontFamily="Consolas"/>
                            <Button Name="BtnBrowseReviewBundle" Grid.Column="2" Content="Browse..." MinWidth="82" Margin="0,0,4,0"/>
                        </Grid>

                        <Grid Grid.Row="1" Margin="0,0,0,10">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="52"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="52"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="52"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Text="Min pwd len" VerticalAlignment="Center" Margin="0,0,6,0"/>
                            <TextBox Name="TxtBaselineMinPwd" Grid.Column="1" Text="12" Margin="0,0,14,0"/>
                            <TextBlock Grid.Column="2" Text="Max age (d)" VerticalAlignment="Center" Margin="0,0,6,0"/>
                            <TextBox Name="TxtBaselineMaxAge" Grid.Column="3" Text="90" Margin="0,0,14,0"/>
                            <TextBlock Grid.Column="4" Text="Inactive (d)" VerticalAlignment="Center" Margin="0,0,6,0"/>
                            <TextBox Name="TxtBaselineInactive" Grid.Column="5" Text="90" Margin="0,0,14,0"/>
                            <TextBlock Grid.Column="6" Text="Allowed admins" VerticalAlignment="Center" Margin="0,0,6,0"/>
                            <TextBox Name="TxtBaselineAdmins" Grid.Column="7" Text="*-500, *-512" Margin="0,0,4,0"
                                     ToolTip="Match by SID (S-1-...), *-500 (local built-in admin), *-512 (Domain Admins), or full DOMAIN\Name"/>
                        </Grid>

                        <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,0,0,10">
                            <Button Name="BtnRunExceptions" Content="Run Checks" Style="{StaticResource PrimaryButton}" Padding="14,5" Margin="0,0,8,0"/>
                            <Button Name="BtnRemoveFinding" Content="Remove" Margin="0,0,8,0"/>
                            <Button Name="BtnSaveFindings" Content="Save Findings" Margin="0,0,8,0"/>
                            <Button Name="BtnLoadFindings" Content="Load Findings" Margin="0,0,8,0"/>
                            <Button Name="BtnExportUar" Content="Export Access List" Margin="0,0,14,0"
                                    ToolTip="Export admin and privileged accounts with blank Reviewer, Decision, ReviewDate, and Comments columns"/>
                            <TextBlock Name="TxtExceptionCount" VerticalAlignment="Center" Foreground="{DynamicResource BrushTextMuted}"/>
                        </StackPanel>

                        <DataGrid Name="GridExceptions" Grid.Row="3" IsReadOnly="False" Margin="0,0,0,14">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="68" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Source" Binding="{Binding Source}" Width="125" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Rule" Binding="{Binding Rule}" Width="145" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Subject" Binding="{Binding Subject}" Width="135" IsReadOnly="True"/>
                                <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="210" IsReadOnly="True"/>
                                <DataGridComboBoxColumn Header="Status"
                                                        ItemsSource="{StaticResource FindingStatusOptions}"
                                                        SelectedItemBinding="{Binding Status, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}"
                                                        Width="95"/>
                                <DataGridTextColumn Header="Owner" Binding="{Binding Owner, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="90"/>
                                <DataGridTextColumn Header="Notes" Binding="{Binding Notes, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="*"/>
                            </DataGrid.Columns>
                        </DataGrid>

                        <TextBlock Grid.Row="4" Text="Terminated users" Style="{StaticResource SectionHeading}"/>

                        <Grid Grid.Row="5" Margin="0,0,0,8">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Text="CSV" VerticalAlignment="Center" Margin="0,0,12,0"/>
                            <TextBox Name="TxtTermCsvPath" Grid.Column="1" Margin="0,0,10,0" FontFamily="Consolas"/>
                            <Button Name="BtnBrowseTermCsv" Grid.Column="2" Content="Browse..." MinWidth="82" Margin="0,0,8,0"/>
                            <Button Name="BtnRunTermCheck" Grid.Column="3" Content="Check List" MinWidth="88" Margin="0,0,4,0"/>
                        </Grid>

                        <DataGrid Name="GridTermResults" Grid.Row="6">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Result" Binding="{Binding Result}" Width="165"/>
                                <DataGridTextColumn Header="ID" Binding="{Binding UserId}" Width="80"/>
                                <DataGridTextColumn Header="Name" Binding="{Binding FullName}" Width="135"/>
                                <DataGridTextColumn Header="Account" Binding="{Binding Account}" Width="150"/>
                                <DataGridTextColumn Header="Terminated" Binding="{Binding TerminationUtc}" Width="90"/>
                                <DataGridTextColumn Header="Enabled" Binding="{Binding IsEnabled}" Width="65"/>
                                <DataGridTextColumn Header="Last logon" Binding="{Binding LastLogon}" Width="*"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Grid>
                </TabItem>

                <TabItem Header="Verify">
                    <Grid Margin="16,14,16,14">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="140"/>
                        </Grid.RowDefinitions>

                        <Grid Grid.Row="0" Margin="0,0,0,12">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <Grid.RowDefinitions>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="Auto"/>
                            </Grid.RowDefinitions>

                            <TextBlock Text="Bundle folder" VerticalAlignment="Center" Margin="0,0,12,8"/>
                            <TextBox Name="TxtVerifyBundlePath" Grid.Column="1" Margin="0,0,10,8" FontFamily="Consolas"/>
                            <Button Name="BtnBrowseVerifyBundle" Grid.Column="2" Content="Browse..." MinWidth="82" Margin="0,0,4,8"/>

                            <TextBlock Grid.Row="1" Text="Expected manifest SHA-256" VerticalAlignment="Center" Margin="0,0,12,8"/>
                            <Grid Grid.Row="1" Grid.Column="1" Grid.ColumnSpan="2" Margin="0,0,4,8">
                                <TextBox Name="TxtExpectedManifestSha" FontFamily="Consolas"/>
                                <TextBlock Name="LblExpectedShaHint" Text="optional hash recorded outside the bundle" IsHitTestVisible="False"
                                           Foreground="{DynamicResource BrushTextHint}" VerticalAlignment="Center" Margin="8,0,0,0" FontSize="11.5"/>
                            </Grid>

                            <TextBlock Grid.Row="2" Text="Export JSON report" VerticalAlignment="Center" Margin="0,0,12,0"/>
                            <Grid Grid.Row="2" Grid.Column="1" Margin="0,0,10,0">
                                <TextBox Name="TxtVerifyReportPath" FontFamily="Consolas"/>
                                <TextBlock Name="LblReportPathHint" Text="optional path outside bundle folder" IsHitTestVisible="False"
                                           Foreground="{DynamicResource BrushTextHint}" VerticalAlignment="Center" Margin="8,0,0,0" FontSize="11.5"/>
                            </Grid>
                            <Button Name="BtnBrowseReportOut" Grid.Column="2" Grid.Row="2" Content="Save As..." MinWidth="82" Margin="0,0,4,0"/>
                        </Grid>

                        <StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,0,0,10">
                            <Button Name="BtnRunVerify" Content="Verify" Style="{StaticResource PrimaryButton}" Padding="18,5" Margin="0,0,8,0"/>
                            <Button Name="BtnLoadTrailFromVerify" Content="Open Audit Log"/>
                        </StackPanel>

                        <Border Name="BdrVerifyBanner" Grid.Row="2" Background="{DynamicResource BrushInputBg}"
                                BorderBrush="{DynamicResource BrushBorder}" BorderThickness="1" Padding="10,7" Margin="0,0,0,12">
                            <TextBlock Name="TxtVerifyBanner" Text="Select a bundle folder and click Verify." Foreground="{DynamicResource BrushTextMuted}"/>
                        </Border>

                        <TextBlock Grid.Row="3" Text="Artifacts" Style="{StaticResource SectionHeading}"/>

                        <DataGrid Name="GridVerifyArtifacts" Grid.Row="4" Margin="0,0,0,12">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="90"/>
                                <DataGridTextColumn Header="Control" Binding="{Binding ControlId}" Width="125"/>
                                <DataGridTextColumn Header="Path" Binding="{Binding Path}" Width="215"/>
                                <DataGridTextColumn Header="Expected Bytes" Binding="{Binding ExpectedBytes}" Width="100"/>
                                <DataGridTextColumn Header="Actual Bytes" Binding="{Binding ActualBytes}" Width="90"/>
                                <DataGridTextColumn Header="Actual SHA-256" Binding="{Binding ActualSha256}" Width="*">
                                    <DataGridTextColumn.ElementStyle>
                                        <Style TargetType="TextBlock"><Setter Property="FontFamily" Value="Consolas"/></Style>
                                    </DataGridTextColumn.ElementStyle>
                                </DataGridTextColumn>
                            </DataGrid.Columns>
                        </DataGrid>

                        <Grid Grid.Row="5" Margin="0,0,0,6">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Text="Findings" Style="{StaticResource SectionHeading}" Margin="0" VerticalAlignment="Center"/>
                            <Button Name="BtnAddVerifyNote" Grid.Column="1" Content="Add Note" Style="{StaticResource SmallButton}" Margin="0,0,6,0"/>
                            <Button Name="BtnRemoveVerifyNote" Grid.Column="2" Content="Remove" Style="{StaticResource SmallButton}" Margin="0,0,6,0"/>
                            <Button Name="BtnSaveVerifyFindings" Grid.Column="3" Content="Save CSV" Style="{StaticResource SmallButton}"/>
                        </Grid>

                        <DataGrid Name="GridVerifyFindings" Grid.Row="6" IsReadOnly="False">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Category" Binding="{Binding Category, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="180"/>
                                <DataGridTextColumn Header="Path" Binding="{Binding Path, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="240"/>
                                <DataGridTextColumn Header="Notes" Binding="{Binding Notes, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Width="*"/>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Grid>
                </TabItem>

                <TabItem Header="Audit Log">
                    <Grid Margin="16,14,16,14">
                        <Grid.RowDefinitions>
                            <RowDefinition Height="Auto"/>
                            <RowDefinition Height="*"/>
                        </Grid.RowDefinitions>

                        <Grid Grid.Row="0" Margin="0,0,0,10">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="200"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Text="audit-trail.jsonl" VerticalAlignment="Center" Margin="0,0,10,0"/>
                            <TextBox Name="TxtTrailPath" Grid.Column="1" Margin="0,0,10,0" FontFamily="Consolas"/>
                            <Button Name="BtnBrowseTrail" Grid.Column="2" Content="Load..." MinWidth="76"/>
                            <TextBlock Grid.Column="3" Text="Filter" VerticalAlignment="Center" Margin="12,0,6,0"/>
                            <TextBox Name="TxtTrailFilter" Grid.Column="4" Margin="0,0,4,0"/>
                        </Grid>

                        <DataGrid Name="GridAuditTrail" Grid.Row="1">
                            <DataGrid.Columns>
                                <DataGridTextColumn Header="Seq" Binding="{Binding seq}" Width="44"/>
                                <DataGridTextColumn Header="UTC time" Binding="{Binding utc_display}" Width="155">
                                    <DataGridTextColumn.ElementStyle>
                                        <Style TargetType="TextBlock"><Setter Property="FontFamily" Value="Consolas"/></Style>
                                    </DataGridTextColumn.ElementStyle>
                                </DataGridTextColumn>
                                <DataGridTextColumn Header="Event" Binding="{Binding event}" Width="135"/>
                                <DataGridTextColumn Header="Source" Binding="{Binding source_label}" Width="115"/>
                                <DataGridTextColumn Header="Status" Binding="{Binding status}" Width="130"/>
                                <DataGridTextColumn Header="Detail" Binding="{Binding detail}" Width="*"/>
                                <DataGridTextColumn Header="Entry hash" Binding="{Binding hash_short}" Width="120">
                                    <DataGridTextColumn.ElementStyle>
                                        <Style TargetType="TextBlock"><Setter Property="FontFamily" Value="Consolas"/></Style>
                                    </DataGridTextColumn.ElementStyle>
                                </DataGridTextColumn>
                            </DataGrid.Columns>
                        </DataGrid>
                    </Grid>
                </TabItem>
            </TabControl>

            <Button Name="BtnToggleTheme" Content="Theme: Plain" Style="{StaticResource SmallButton}"
                    HorizontalAlignment="Right" VerticalAlignment="Top" Margin="0,1,0,0" Padding="10,4"
                    ToolTip="Click to switch between Plain, Graphite, and Sage themes"/>
        </Grid>
    </DockPanel>
</Window>
'@

$reader = [System.Xml.XmlNodeReader]::new($xaml)
$window = [System.Windows.Markup.XamlReader]::Load($reader)
$appIcon = New-AppWindowIcon
$window.Icon = $appIcon
Apply-ThemeResources -TargetWindow $window -ThemeName $script:CurrentTheme

$ui = @{}
foreach ($ctrlName in @(
    'BdrElevationWarning', 'TxtStatus', 'PrgBusy', 'TxtHostMeta', 'BtnToggleTheme', 'MainTabs',
    'TxtOutputRoot', 'BtnBrowseOutput', 'TxtEngagementRef', 'TxtDomainName', 'LblDomainHint',
    'DtpPeriodStart', 'DtpPeriodEnd', 'TxtExtraGroups', 'LblExtraGroupsHint',
    'ChkAdAccess', 'ChkLocalHost', 'ChkSecEvents', 'ChkExactLastLogon',
    'BtnRunCollection', 'BtnOpenBundleDir', 'BtnReviewCollected',
    'TxtResultsHint', 'GridControlSummary', 'ExpIntegrity',
    'TxtLastBundlePath', 'TxtLastManifestSha', 'BtnCopyManifestHash',
    'TxtLastSumsSha', 'BtnCopySumsHash', 'TxtLastChainHead', 'BtnCopyChainHead',
    'TxtReviewBundlePath', 'BtnBrowseReviewBundle',
    'TxtBaselineMinPwd', 'TxtBaselineMaxAge', 'TxtBaselineInactive', 'TxtBaselineAdmins',
    'BtnRunExceptions', 'BtnRemoveFinding', 'BtnSaveFindings', 'BtnLoadFindings', 'BtnExportUar', 'TxtExceptionCount', 'GridExceptions',
    'TxtTermCsvPath', 'BtnBrowseTermCsv', 'BtnRunTermCheck', 'GridTermResults',
    'TxtVerifyBundlePath', 'BtnBrowseVerifyBundle', 'TxtExpectedManifestSha', 'LblExpectedShaHint',
    'TxtVerifyReportPath', 'LblReportPathHint', 'BtnBrowseReportOut', 'BtnRunVerify', 'BtnLoadTrailFromVerify',
    'BdrVerifyBanner', 'TxtVerifyBanner', 'GridVerifyArtifacts',
    'BtnAddVerifyNote', 'BtnRemoveVerifyNote', 'BtnSaveVerifyFindings', 'GridVerifyFindings',
    'TxtTrailPath', 'BtnBrowseTrail', 'TxtTrailFilter', 'GridAuditTrail'
)) {
    $ui[$ctrlName] = $window.FindName($ctrlName)
}

if (-not $isElevated) {
    $ui.BdrElevationWarning.Visibility = 'Visible'
}

$ui.TxtHostMeta.Text = "$env:COMPUTERNAME  |  $operatorName  |  PS $($PSVersionTable.PSVersion)"

$todayUtc = [DateTime]::UtcNow.Date
$defaultOutputDir = Join-Path -Path $kitRoot -ChildPath 'output'
$ui.TxtOutputRoot.Text = $defaultOutputDir
$ui.TxtEngagementRef.Text = "REVIEW-$($todayUtc.Year)"
$ui.DtpPeriodStart.SelectedDate = $todayUtc.AddDays(-90)
$ui.DtpPeriodEnd.SelectedDate = $todayUtc

$script:LastVerifyState = $null
$script:ExceptionRows = [System.Collections.ObjectModel.ObservableCollection[object]]::new()
$script:VerifyFindingRows = [System.Collections.ObjectModel.ObservableCollection[object]]::new()
$ui.GridExceptions.ItemsSource = $script:ExceptionRows
$ui.GridVerifyFindings.ItemsSource = $script:VerifyFindingRows

function Update-VerifyBannerTheme {
    if ($null -eq $script:LastVerifyState) {
        $ui.BdrVerifyBanner.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'BrushInputBg')
        $ui.BdrVerifyBanner.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'BrushBorder')
        $ui.TxtVerifyBanner.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'BrushTextMuted')
        return
    }
    if ($script:LastVerifyState -eq 'OK') {
        $ui.BdrVerifyBanner.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'BrushOkBg')
        $ui.BdrVerifyBanner.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'BrushOkBorder')
        $ui.TxtVerifyBanner.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'BrushOkText')
    }
    else {
        $ui.BdrVerifyBanner.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'BrushErrBg')
        $ui.BdrVerifyBanner.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'BrushErrBorder')
        $ui.TxtVerifyBanner.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'BrushErrText')
    }
}

$ui.BtnToggleTheme.Add_Click({
    $idx = [Array]::IndexOf($script:ThemeOrder, $script:CurrentTheme)
    $script:CurrentTheme = $script:ThemeOrder[($idx + 1) % $script:ThemeOrder.Length]
    Apply-ThemeResources -TargetWindow $window -ThemeName $script:CurrentTheme
    $ui.BtnToggleTheme.Content = "Theme: $($script:CurrentTheme)"
    Update-VerifyBannerTheme
})

function Bind-PlaceholderHint {
    param(
        [System.Windows.Controls.TextBox]$Box,
        [System.Windows.Controls.TextBlock]$Hint
    )

    $update = {
        $Hint.Visibility = if ([string]::IsNullOrEmpty($Box.Text)) { 'Visible' } else { 'Collapsed' }
    }.GetNewClosure()

    $Box.Add_TextChanged($update)
    & $update
}

Bind-PlaceholderHint -Box $ui.TxtDomainName -Hint $ui.LblDomainHint
Bind-PlaceholderHint -Box $ui.TxtExtraGroups -Hint $ui.LblExtraGroupsHint
Bind-PlaceholderHint -Box $ui.TxtExpectedManifestSha -Hint $ui.LblExpectedShaHint
Bind-PlaceholderHint -Box $ui.TxtVerifyReportPath -Hint $ui.LblReportPathHint

function Get-SourceLabel {
    param([string]$ControlId)
    switch ($ControlId) {
        'AD_ACCESS'       { return 'Directory' }
        'LOCAL_HOST'      { return 'This computer' }
        'SECURITY_EVENTS' { return 'Security log' }
        default           { return $ControlId }
    }
}

function Format-FriendlyStatus {
    param([string]$Code)
    switch ($Code) {
        'COLLECTED'            { return 'Collected' }
        'PARTIAL'              { return 'Partial' }
        'PARTIAL_LOG_COVERAGE' { return 'Partial log coverage' }
        'COLLECTED_TRUNCATED'  { return 'Truncated' }
        'NO_EVENTS_IN_WINDOW'  { return 'No events' }
        'NOT_COLLECTED'        { return 'Not collected' }
        default                { return $Code }
    }
}

function New-BoundDataGrid {
    param(
        [object[]]$Columns,
        [AllowNull()][AllowEmptyCollection()][object[]]$Rows = @()
    )

    $rowArray = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $Rows) {
        foreach ($r in $Rows) {
            if ($null -ne $r) { $rowArray.Add($r) }
        }
    }
    $grid = New-Object System.Windows.Controls.DataGrid
    $grid.AutoGenerateColumns = $false
    $grid.IsReadOnly = $true
    $grid.GridLinesVisibility = [System.Windows.Controls.DataGridGridLinesVisibility]::Horizontal
    $grid.HeadersVisibility = [System.Windows.Controls.DataGridHeadersVisibility]::Column
    $grid.RowHeaderWidth = 0
    $grid.CanUserAddRows = $false
    $grid.CanUserDeleteRows = $false

    foreach ($colDef in $Columns) {
        $col = New-Object System.Windows.Controls.DataGridTextColumn
        $col.Header = $colDef.Header
        $col.Binding = New-Object System.Windows.Data.Binding($colDef.Binding)
        if ($colDef.Width -eq '*') {
            $col.Width = [System.Windows.Controls.DataGridLength]::new(1, [System.Windows.Controls.DataGridLengthUnitType]::Star)
        }
        else {
            $col.Width = [System.Windows.Controls.DataGridLength]::new([double]$colDef.Width)
        }
        [void]$grid.Columns.Add($col)
    }

    $grid.ItemsSource = $rowArray.ToArray()
    return $grid
}

function Show-SourceDetailWindow {
    param(
        [string]$BundlePath,
        [string]$ControlId,
        [string]$SummaryText
    )

    if ([string]::IsNullOrWhiteSpace($BundlePath) -or -not (Test-Path -LiteralPath $BundlePath -PathType Container)) {
        return
    }

    $artDir = Join-Path -Path $BundlePath -ChildPath 'artifacts'
    $sourceTitle = Get-SourceLabel -ControlId $ControlId

    [xml]$detailXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Width="920" Height="560" MinWidth="720" MinHeight="420"
        WindowStartupLocation="CenterOwner"
        Background="{DynamicResource BrushWindowBg}"
        Foreground="{DynamicResource BrushText}"
        FontFamily="Segoe UI" FontSize="12">
    <Window.Resources>
        <Style TargetType="Button">
            <Setter Property="Padding" Value="11,4"/>
            <Setter Property="Background" Value="{DynamicResource BrushButtonBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border Name="BtnBorder" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" Padding="{TemplateBinding Padding}" CornerRadius="2">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="BtnBorder" Property="Background" Value="{DynamicResource BrushButtonHoverBg}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="TextBox">
            <Setter Property="Padding" Value="6,4"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Background" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="CaretBrush" Value="{DynamicResource BrushText}"/>
        </Style>
        <Style TargetType="TabControl">
            <Setter Property="Background" Value="{DynamicResource BrushSurfaceBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TabControl">
                        <Grid KeyboardNavigation.TabNavigation="Local">
                            <Grid.RowDefinitions>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="*"/>
                            </Grid.RowDefinitions>
                            <TabPanel Grid.Row="0" IsItemsHost="True" Background="Transparent" Panel.ZIndex="1"/>
                            <Border Grid.Row="1" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                    BorderThickness="{TemplateBinding BorderThickness}" Margin="0,-1,0,0"
                                    TextElement.Foreground="{DynamicResource BrushText}">
                                <ContentPresenter ContentSource="SelectedContent"/>
                            </Border>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="TabItem">
            <Setter Property="Foreground" Value="{DynamicResource BrushTextMuted}"/>
            <Setter Property="Background" Value="{DynamicResource BrushTabInactiveBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TabItem">
                        <Border Name="TabBorder" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="1,1,1,0" Padding="12,5" Margin="0,0,2,0">
                            <ContentPresenter ContentSource="Header" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsSelected" Value="True">
                                <Setter TargetName="TabBorder" Property="Background" Value="{DynamicResource BrushSurfaceBg}"/>
                                <Setter Property="Foreground" Value="{DynamicResource BrushHeading}"/>
                                <Setter Property="FontWeight" Value="SemiBold"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <Style TargetType="DataGrid">
            <Setter Property="Background" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="HorizontalGridLinesBrush" Value="{DynamicResource BrushGridLine}"/>
            <Setter Property="RowBackground" Value="{DynamicResource BrushInputBg}"/>
            <Setter Property="AlternatingRowBackground" Value="{DynamicResource BrushAltRowBg}"/>
        </Style>
        <Style TargetType="DataGridColumnHeader">
            <Setter Property="Background" Value="{DynamicResource BrushHeaderBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource BrushText}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="8,5"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BrushGridLine}"/>
            <Setter Property="BorderThickness" Value="0,0,1,1"/>
        </Style>
        <Style TargetType="DataGridCell">
            <Setter Property="Padding" Value="6,4"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Style.Triggers>
                <Trigger Property="IsSelected" Value="True">
                    <Setter Property="Background" Value="{DynamicResource BrushSelectBg}"/>
                    <Setter Property="Foreground" Value="{DynamicResource BrushSelectText}"/>
                </Trigger>
            </Style.Triggers>
        </Style>
    </Window.Resources>
    <Grid Margin="14">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <Grid Grid.Row="0" Margin="0,0,0,10">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="210"/>
            </Grid.ColumnDefinitions>
            <TextBlock Name="TxtDetailSummary" VerticalAlignment="Center" Foreground="{DynamicResource BrushTextMuted}" TextWrapping="Wrap"/>
            <TextBlock Grid.Column="1" Text="Filter" VerticalAlignment="Center" Margin="12,0,6,0"/>
            <TextBox Name="TxtDetailFilter" Grid.Column="2"/>
        </Grid>

        <TabControl Name="DetailTabs" Grid.Row="1"/>

        <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
            <Button Name="BtnCloseDetail" Content="Close" MinWidth="76"/>
        </StackPanel>
    </Grid>
</Window>
'@

    $dWin = [System.Windows.Markup.XamlReader]::Load([System.Xml.XmlNodeReader]::new($detailXaml))
    if ($window.IsLoaded) {
        $dWin.Owner = $window
    }
    $dWin.Icon = $appIcon
    $dWin.Title = $sourceTitle
    Apply-ThemeResources -TargetWindow $dWin -ThemeName $script:CurrentTheme
    $dWin.Add_SourceInitialized({
        param($srcWin, $evtArgs)
        Set-WindowDarkTitleBar -TargetWindow $srcWin -Enabled ([bool]$script:Themes[$script:CurrentTheme]['IsDark'])
    })

    $dSummary = $dWin.FindName('TxtDetailSummary')
    $dFilter = $dWin.FindName('TxtDetailFilter')
    $dTabs = $dWin.FindName('DetailTabs')
    $dClose = $dWin.FindName('BtnCloseDetail')
    $dSummary.Text = $SummaryText

    $tabBindings = [System.Collections.Generic.List[object]]::new()

    function Add-DetailTab {
        param(
            [string]$Header,
            [object[]]$Columns,
            [AllowNull()][AllowEmptyCollection()][object[]]$Rows = @()
        )
        $cleanList = [System.Collections.Generic.List[object]]::new()
        if ($null -ne $Rows) {
            foreach ($r in $Rows) {
                if ($null -ne $r) { $cleanList.Add($r) }
            }
        }
        $rowArray = $cleanList.ToArray()
        $tab = New-Object System.Windows.Controls.TabItem
        $tab.Header = "$Header ($($cleanList.Count))"
        $grid = New-BoundDataGrid -Columns $Columns -Rows $rowArray
        $grid.Margin = New-Object System.Windows.Thickness(10)
        $tab.Content = $grid
        [void]$dTabs.Items.Add($tab)
        $tabBindings.Add([PSCustomObject]@{ Grid = $grid; AllRows = $rowArray })
    }

    if ($ControlId -eq 'LOCAL_HOST') {
        $adminBySid = @{}
        $localAdminsPath = Join-Path -Path $artDir -ChildPath 'local-administrators.csv'
        $adminRows = @(if (Test-Path -LiteralPath $localAdminsPath -PathType Leaf) { Import-Csv -LiteralPath $localAdminsPath })
        foreach ($adm in $adminRows) {
            if ($adm.PrincipalSid) {
                $adminBySid[$adm.PrincipalSid] = if ($adm.IsBuiltInAdmin -ieq 'true') { 'Administrators (Built-in)' } else { 'Administrators' }
            }
        }

        $localUsersPath = Join-Path -Path $artDir -ChildPath 'local-users.csv'
        $userRows = @(if (Test-Path -LiteralPath $localUsersPath -PathType Leaf) {
            Import-Csv -LiteralPath $localUsersPath | ForEach-Object {
                $perm = if ($_.Sid -and $adminBySid.ContainsKey($_.Sid)) { $adminBySid[$_.Sid] } else { 'Standard user' }
                [PSCustomObject]@{
                    AccountName      = $_.AccountName
                    Permissions      = $perm
                    IsEnabled        = $_.IsEnabled
                    PasswordRequired = $_.PasswordRequired
                    LastLogonUtc     = $_.LastLogonUtc
                    PrincipalSource  = $_.PrincipalSource
                    Description      = $_.Description
                }
            }
        })

        Add-DetailTab -Header 'Users' -Rows $userRows -Columns @(
            @{ Header = 'Account';          Binding = 'AccountName';      Width = 145 }
            @{ Header = 'Permissions';      Binding = 'Permissions';      Width = 155 }
            @{ Header = 'Enabled';          Binding = 'IsEnabled';        Width = 68 }
            @{ Header = 'Pwd required';     Binding = 'PasswordRequired'; Width = 85 }
            @{ Header = 'Last logon (UTC)'; Binding = 'LastLogonUtc';     Width = 150 }
            @{ Header = 'Source';           Binding = 'PrincipalSource';  Width = 85 }
            @{ Header = 'Description';      Binding = 'Description';      Width = '*' }
        )

        Add-DetailTab -Header 'Administrators' -Rows $adminRows -Columns @(
            @{ Header = 'Principal';    Binding = 'PrincipalName';  Width = 220 }
            @{ Header = 'Class';        Binding = 'MemberClass';    Width = 100 }
            @{ Header = 'Built-in RID'; Binding = 'IsBuiltInAdmin'; Width = 85 }
            @{ Header = 'Orphaned SID'; Binding = 'IsOrphanedSid';  Width = 90 }
            @{ Header = 'SID';          Binding = 'PrincipalSid';   Width = '*' }
        )

        $pwdPath = Join-Path -Path $artDir -ChildPath 'local-password-policy.csv'
        $pwdRows = @(if (Test-Path -LiteralPath $pwdPath -PathType Leaf) { Import-Csv -LiteralPath $pwdPath })
        Add-DetailTab -Header 'Password Policy' -Rows $pwdRows -Columns @(
            @{ Header = 'Host';            Binding = 'HostName';                  Width = 135 }
            @{ Header = 'Min len';         Binding = 'MinPasswordLength';         Width = 65 }
            @{ Header = 'History';         Binding = 'PasswordHistoryCount';      Width = 65 }
            @{ Header = 'Max age (d)';     Binding = 'MaxPasswordAgeDays';        Width = 85 }
            @{ Header = 'Lockout thresh';  Binding = 'LockoutThreshold';          Width = 95 }
            @{ Header = 'Lockout dur (m)'; Binding = 'LockoutDurationMinutes';    Width = 105 }
            @{ Header = 'Window (m)';      Binding = 'LockoutObservationMinutes'; Width = '*' }
        )

        $apPath = Join-Path -Path $artDir -ChildPath 'local-audit-policy.csv'
        $apRows = @(if (Test-Path -LiteralPath $apPath -PathType Leaf) { Import-Csv -LiteralPath $apPath })
        Add-DetailTab -Header 'Audit Policy' -Rows $apRows -Columns @(
            @{ Header = 'Subcategory'; Binding = 'Subcategory';      Width = 280 }
            @{ Header = 'Inclusion';   Binding = 'InclusionSetting'; Width = 175 }
            @{ Header = 'Exclusion';   Binding = 'ExclusionSetting'; Width = '*' }
        )
    }
    elseif ($ControlId -eq 'AD_ACCESS') {
        $privPath = Join-Path -Path $artDir -ChildPath 'ad-privileged-members.csv'
        $privRows = @(if (Test-Path -LiteralPath $privPath -PathType Leaf) { Import-Csv -LiteralPath $privPath })
        $groupsBySid = @{}
        foreach ($pr in $privRows) {
            if ($pr.MemberSid) {
                $tag = if ($pr.IsDirectMember -ieq 'false') { "$($pr.PrivilegedGroup) (nested)" } else { $pr.PrivilegedGroup }
                if (-not $groupsBySid.ContainsKey($pr.MemberSid)) { $groupsBySid[$pr.MemberSid] = [System.Collections.Generic.List[string]]::new() }
                $groupsBySid[$pr.MemberSid].Add($tag)
            }
        }

        $adUsersPath = Join-Path -Path $artDir -ChildPath 'ad-users.csv'
        $adUserRows = @(if (Test-Path -LiteralPath $adUsersPath -PathType Leaf) {
            Import-Csv -LiteralPath $adUsersPath | ForEach-Object {
                $perms = if ($_.ObjectSid -and $groupsBySid.ContainsKey($_.ObjectSid)) { ($groupsBySid[$_.ObjectSid] -join ', ') } else { 'Standard user' }
                $exactCol = $_.PSObject.Properties['ExactLastLogonUtc']
                $effectiveLogon = if ($null -ne $exactCol -and -not [string]::IsNullOrWhiteSpace([string]$exactCol.Value)) { [string]$exactCol.Value } else { $_.LastLogonTimestampUtc }
                [PSCustomObject]@{
                    SamAccountName        = $_.SamAccountName
                    DisplayName           = $_.DisplayName
                    Department            = $_.Department
                    IsEnabled             = $_.IsEnabled
                    Permissions           = $perms
                    PasswordNeverExpires  = $_.PasswordNeverExpires
                    LastLogonTimestampUtc = $effectiveLogon
                }
            }
        })

        Add-DetailTab -Header 'Users' -Rows $adUserRows -Columns @(
            @{ Header = 'Account';          Binding = 'SamAccountName';        Width = 130 }
            @{ Header = 'Display name';     Binding = 'DisplayName';           Width = 150 }
            @{ Header = 'Department';       Binding = 'Department';            Width = 110 }
            @{ Header = 'Enabled';          Binding = 'IsEnabled';             Width = 65 }
            @{ Header = 'Permissions';      Binding = 'Permissions';           Width = 180 }
            @{ Header = 'Non-expiring pwd'; Binding = 'PasswordNeverExpires';  Width = 105 }
            @{ Header = 'Last logon (UTC)'; Binding = 'LastLogonTimestampUtc'; Width = '*' }
        )

        Add-DetailTab -Header 'Privileged Groups' -Rows $privRows -Columns @(
            @{ Header = 'Group';         Binding = 'PrivilegedGroup';            Width = 165 }
            @{ Header = 'Member';        Binding = 'MemberSamAccountName';       Width = 145 }
            @{ Header = 'Class';         Binding = 'MemberObjectClass';          Width = 100 }
            @{ Header = 'Enabled';       Binding = 'IsEnabled';                  Width = 65 }
            @{ Header = 'Direct';        Binding = 'IsDirectMember';             Width = 65 }
            @{ Header = 'Foreign (FSP)'; Binding = 'IsForeignSecurityPrincipal'; Width = 90 }
            @{ Header = 'SID';           Binding = 'MemberSid';                  Width = '*' }
        )

        $adPolPath = Join-Path -Path $artDir -ChildPath 'ad-password-policy.csv'
        $adPolRows = @(if (Test-Path -LiteralPath $adPolPath -PathType Leaf) { Import-Csv -LiteralPath $adPolPath })
        Add-DetailTab -Header 'Password Policies' -Rows $adPolRows -Columns @(
            @{ Header = 'Type';       Binding = 'PolicyType';           Width = 140 }
            @{ Header = 'Name';       Binding = 'PolicyName';           Width = 175 }
            @{ Header = 'Min len';    Binding = 'MinPasswordLength';    Width = 65 }
            @{ Header = 'History';    Binding = 'PasswordHistoryCount'; Width = 65 }
            @{ Header = 'Lockout';    Binding = 'LockoutThreshold';     Width = 65 }
            @{ Header = 'Complexity'; Binding = 'ComplexityEnabled';    Width = 80 }
            @{ Header = 'Applies to'; Binding = 'AppliesTo';            Width = '*' }
        )
    }
    elseif ($ControlId -eq 'SECURITY_EVENTS') {
        $secPath = Join-Path -Path $artDir -ChildPath 'security-change-events.csv'
        $secRows = @(if (Test-Path -LiteralPath $secPath -PathType Leaf) { Import-Csv -LiteralPath $secPath })
        Add-DetailTab -Header 'Security Events' -Rows $secRows -Columns @(
            @{ Header = 'UTC time'; Binding = 'EventTimeUtc';  Width = 165 }
            @{ Header = 'Event ID'; Binding = 'EventId';       Width = 70 }
            @{ Header = 'Action';   Binding = 'Action';        Width = 165 }
            @{ Header = 'Actor';    Binding = 'ActorAccount';  Width = 155 }
            @{ Header = 'Target';   Binding = 'TargetAccount'; Width = 155 }
            @{ Header = 'Member';   Binding = 'MemberName';    Width = '*' }
        )
    }

    $dFilter.Add_TextChanged({
        $needle = $dFilter.Text.Trim()
        foreach ($tb in $tabBindings) {
            if ([string]::IsNullOrWhiteSpace($needle)) {
                $tb.Grid.ItemsSource = $tb.AllRows
            }
            else {
                $matched = @($tb.AllRows | Where-Object {
                    $hit = $false
                    foreach ($p in $_.PSObject.Properties) {
                        if ([string]$p.Value -like "*$needle*") { $hit = $true; break }
                    }
                    $hit
                })
                $tb.Grid.ItemsSource = $matched
            }
        }
    }.GetNewClosure())

    $dClose.Add_Click({ $dWin.Close() }.GetNewClosure())
    [void]$dWin.ShowDialog()
}

$script:ActiveJob = $null
$script:TrailEntries = @()

function Set-BusyState {
    param([bool]$IsBusy, [string]$StatusMessage)
    $ui.BtnRunCollection.IsEnabled = -not $IsBusy
    $ui.BtnRunVerify.IsEnabled = -not $IsBusy
    $ui.PrgBusy.Visibility = if ($IsBusy) { 'Visible' } else { 'Collapsed' }
    $ui.TxtStatus.Text = $StatusMessage
}

function Show-FolderDialog {
    param([string]$Description, [string]$InitialPath)
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = $Description
    if ($InitialPath -and (Test-Path -LiteralPath $InitialPath -PathType Container)) {
        $dialog.SelectedPath = $InitialPath
    }
    try {
        if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dialog.SelectedPath
        }
        return $null
    }
    finally {
        $dialog.Dispose()
    }
}

function Load-AuditTrailFile {
    param([string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        [System.Windows.MessageBox]::Show("Audit log not found:`n$FilePath", 'Attest', 'OK', 'Warning') | Out-Null
        return
    }

    $ui.TxtTrailPath.Text = $FilePath
    $parsed = [System.Collections.Generic.List[object]]::new()
    foreach ($line in [System.IO.File]::ReadAllLines($FilePath, [System.Text.Encoding]::UTF8)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $entry = $line | ConvertFrom-Json
        $hashStr = [string]$entry.entry_hash
        [DateTimeOffset]$ts = [DateTimeOffset]::MinValue
        $tsLabel = if ([DateTimeOffset]::TryParse([string]$entry.timestamp_utc, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$ts)) {
            $ts.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture) + ' UTC'
        }
        else {
            [string]$entry.timestamp_utc
        }

        $parsed.Add([PSCustomObject]@{
            seq          = $entry.seq
            utc_display  = $tsLabel
            event        = $entry.event
            source_label = Get-SourceLabel -ControlId ([string]$entry.control_id)
            status       = $entry.status
            detail       = $entry.detail
            hash_short   = if ($hashStr.Length -ge 16) { $hashStr.Substring(0, 16) + '...' } else { $hashStr }
        })
    }

    $script:TrailEntries = @($parsed)
    $ui.TxtTrailFilter.Text = ''
    $ui.GridAuditTrail.ItemsSource = $script:TrailEntries
    $ui.TxtStatus.Text = "Loaded $($script:TrailEntries.Count) audit log entries."
}

function Invoke-ExceptionsReview {
    $bPath = $ui.TxtReviewBundlePath.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($bPath) -or -not (Test-Path -LiteralPath $bPath -PathType Container)) {
        [System.Windows.MessageBox]::Show('Select a valid bundle folder first.', 'Attest', 'OK', 'Warning') | Out-Null
        return
    }

    [int]$minPwd = 12
    [int]$maxAge = 90
    [int]$inact = 90
    if (-not [int]::TryParse($ui.TxtBaselineMinPwd.Text.Trim(), [ref]$minPwd) -or
        -not [int]::TryParse($ui.TxtBaselineMaxAge.Text.Trim(), [ref]$maxAge) -or
        -not [int]::TryParse($ui.TxtBaselineInactive.Text.Trim(), [ref]$inact)) {
        [System.Windows.MessageBox]::Show('Baseline thresholds must be whole numbers.', 'Validation', 'OK', 'Warning') | Out-Null
        return
    }

    $allowedAdmins = @($ui.TxtBaselineAdmins.Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $rows = @(Get-BundleExceptions -BundlePath $bPath -MinPasswordLength $minPwd -MaxPasswordAgeDays $maxAge -InactivityDays $inact -AllowedLocalAdmins $allowedAdmins)

    $script:ExceptionRows.Clear()
    foreach ($r in $rows) { $script:ExceptionRows.Add($r) }
    $count = $script:ExceptionRows.Count
    $ui.TxtExceptionCount.Text = if ($count -eq 1) { '1 finding' } else { "$count findings" }
    $ui.TxtStatus.Text = "Checks finished ($count findings)."
}

function Start-BackgroundScript {
    param(
        [string]$JobKind,
        [string]$ScriptPath,
        [hashtable]$Parameters,
        [string]$StatusMessage
    )

    if ($null -ne $script:ActiveJob) { return }

    $ps = [powershell]::Create()
    [void]$ps.AddCommand($ScriptPath)
    foreach ($key in $Parameters.Keys) {
        [void]$ps.AddParameter($key, $Parameters[$key])
    }

    $handle = $ps.BeginInvoke()
    $script:ActiveJob = [PSCustomObject]@{
        Kind       = $JobKind
        PowerShell = $ps
        Handle     = $handle
    }
    Set-BusyState -IsBusy $true -StatusMessage $StatusMessage
    $script:PollTimer.Start()
}

$script:PollTimer = [System.Windows.Threading.DispatcherTimer]::new()
$script:PollTimer.Interval = [TimeSpan]::FromMilliseconds(150)
$script:PollTimer.Add_Tick({
    if ($null -eq $script:ActiveJob -or -not $script:ActiveJob.Handle.IsCompleted) {
        return
    }

    $script:PollTimer.Stop()
    $job = $script:ActiveJob
    $script:ActiveJob = $null

    $output = $null
    $errMsg = $null
    try {
        $output = $job.PowerShell.EndInvoke($job.Handle)
        if ($job.PowerShell.HadErrors -and $job.PowerShell.Streams.Error.Count -gt 0) {
            $errMsg = ($job.PowerShell.Streams.Error | ForEach-Object { $_.ToString() }) -join "`n"
        }
    }
    catch [System.Exception] {
        $errMsg = $_.Exception.Message
        if ($_.Exception.InnerException) {
            $errMsg = $_.Exception.InnerException.Message
        }
    }
    finally {
        $job.PowerShell.Dispose()
    }

    if ($errMsg) {
        Set-BusyState -IsBusy $false -StatusMessage 'Operation failed.'
        [System.Windows.MessageBox]::Show($errMsg, 'Attest', 'OK', 'Error') | Out-Null
        return
    }

    $record = if ($output -and $output.Count -gt 0) { $output[$output.Count - 1] } else { $null }

    if ($job.Kind -eq 'COLLECT' -and $null -ne $record) {
        $ui.TxtLastBundlePath.Text = $record.BundlePath
        $ui.TxtLastManifestSha.Text = $record.ManifestSha256
        $ui.TxtLastSumsSha.Text = $record.SumsFileSha256
        $ui.TxtLastChainHead.Text = $record.ChainHeadHash

        $ui.BtnCopyManifestHash.IsEnabled = $true
        $ui.BtnCopySumsHash.IsEnabled = $true
        $ui.BtnCopyChainHead.IsEnabled = $true
        $ui.BtnOpenBundleDir.IsEnabled = $true
        $ui.BtnReviewCollected.IsEnabled = $true
        $ui.TxtResultsHint.Visibility = 'Visible'

        $ctrlRows = [System.Collections.Generic.List[object]]::new()
        foreach ($prop in $record.Controls.PSObject.Properties) {
            $ctrlRows.Add([PSCustomObject]@{
                ControlId = $prop.Name
                Source    = Get-SourceLabel -ControlId $prop.Name
                Status    = Format-FriendlyStatus -Code ([string]$prop.Value['status'])
                Summary   = [string]$prop.Value['detail']
            })
        }
        $ui.GridControlSummary.ItemsSource = @($ctrlRows)

        $ui.TxtVerifyBundlePath.Text = $record.BundlePath
        $ui.TxtExpectedManifestSha.Text = $record.ManifestSha256
        $ui.TxtReviewBundlePath.Text = $record.BundlePath

        $newTrailPath = Join-Path -Path $record.BundlePath -ChildPath 'audit-trail.jsonl'
        if (Test-Path -LiteralPath $newTrailPath -PathType Leaf) {
            Load-AuditTrailFile -FilePath $newTrailPath
        }

        Set-BusyState -IsBusy $false -StatusMessage "Saved bundle $($record.BundleId)"
    }
    elseif ($job.Kind -eq 'VERIFY' -and $null -ne $record) {
        if ($record.is_intact) {
            $script:LastVerifyState = 'OK'
            $ui.TxtVerifyBanner.FontWeight = 'SemiBold'
            $ui.TxtVerifyBanner.Text = "Verified: $($record.artifact_count) artifacts intact, $($record.audit_chain_entries) log entries valid, 0 findings."
        }
        else {
            $script:LastVerifyState = 'FAIL'
            $ui.TxtVerifyBanner.FontWeight = 'SemiBold'
            $ui.TxtVerifyBanner.Text = "Verification failed: $($record.finding_count) finding(s) detected."
        }
        Update-VerifyBannerTheme

        $ui.GridVerifyArtifacts.ItemsSource = @($record.artifacts)
        $script:VerifyFindingRows.Clear()
        foreach ($f in @($record.findings)) {
            $noteVal = if ($f.PSObject.Properties['Notes'] -and -not [string]::IsNullOrWhiteSpace([string]$f.Notes)) {
                [string]$f.Notes
            } else {
                [string]$f.Message
            }
            $script:VerifyFindingRows.Add([PSCustomObject]@{
                Category = [string]$f.Category
                Path     = [string]$f.Path
                Notes    = $noteVal
            })
        }
        Set-BusyState -IsBusy $false -StatusMessage "Verification finished ($($record.finding_count) findings)"
    }
    else {
        Set-BusyState -IsBusy $false -StatusMessage 'Ready'
    }
})

# Walk up from clicked element (LogicalTreeHelper for TextElements like Run, VisualTreeHelper for Visuals).
$ui.GridControlSummary.Add_PreviewMouseLeftButtonUp({
    param($sender, $e)
    $dep = $e.OriginalSource -as [System.Windows.DependencyObject]
    while ($null -ne $dep -and -not ($dep -is [System.Windows.Controls.DataGridRow])) {
        if ($dep -is [System.Windows.Media.Visual] -or $dep -is [System.Windows.Media.Media3D.Visual3D]) {
            $dep = [System.Windows.Media.VisualTreeHelper]::GetParent($dep)
        }
        else {
            $dep = [System.Windows.LogicalTreeHelper]::GetParent($dep)
        }
    }
    if ($null -eq $dep) { return }

    $rowItem = $dep.Item
    $bundlePath = $ui.TxtLastBundlePath.Text.Trim()
    if ($null -ne $rowItem -and $rowItem.PSObject.Properties['ControlId'] -and -not [string]::IsNullOrWhiteSpace($bundlePath)) {
        Show-SourceDetailWindow -BundlePath $bundlePath -ControlId ([string]$rowItem.ControlId) -SummaryText ([string]$rowItem.Summary)
    }
})

$ui.BtnBrowseOutput.Add_Click({
    $picked = Show-FolderDialog -Description 'Select output folder for evidence bundles' -InitialPath $ui.TxtOutputRoot.Text
    if ($picked) { $ui.TxtOutputRoot.Text = $picked }
})

$ui.BtnBrowseReviewBundle.Add_Click({
    $picked = Show-FolderDialog -Description 'Select evidence bundle folder' -InitialPath $ui.TxtReviewBundlePath.Text
    if ($picked) { $ui.TxtReviewBundlePath.Text = $picked }
})

$ui.BtnBrowseVerifyBundle.Add_Click({
    $picked = Show-FolderDialog -Description 'Select evidence bundle folder containing manifest.json' -InitialPath $ui.TxtVerifyBundlePath.Text
    if ($picked) { $ui.TxtVerifyBundlePath.Text = $picked }
})

$ui.BtnBrowseReportOut.Add_Click({
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'JSON Report (*.json)|*.json'
    $dlg.FileName = 'verification-report.json'
    if (Test-Path -LiteralPath $ui.TxtOutputRoot.Text -PathType Container) { $dlg.InitialDirectory = $ui.TxtOutputRoot.Text }
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $ui.TxtVerifyReportPath.Text = $dlg.FileName
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.ChkAdAccess.Add_Checked({ $ui.ChkExactLastLogon.IsEnabled = $true })
$ui.ChkAdAccess.Add_Unchecked({
    $ui.ChkExactLastLogon.IsChecked = $false
    $ui.ChkExactLastLogon.IsEnabled = $false
})

$ui.BtnRunCollection.Add_Click({
    $outRoot = $ui.TxtOutputRoot.Text.Trim()
    $engRef = $ui.TxtEngagementRef.Text.Trim()

    if ([string]::IsNullOrWhiteSpace($outRoot)) {
        [System.Windows.MessageBox]::Show('Specify an output folder.', 'Validation', 'OK', 'Warning') | Out-Null
        return
    }
    if ($engRef -notmatch '^[A-Za-z0-9._-]+$') {
        [System.Windows.MessageBox]::Show('Review ref may only contain letters, digits, dots, underscores, and hyphens.', 'Validation', 'OK', 'Warning') | Out-Null
        return
    }

    $controls = [System.Collections.Generic.List[string]]::new()
    if ($ui.ChkAdAccess.IsChecked) { $controls.Add('AD_ACCESS') }
    if ($ui.ChkLocalHost.IsChecked) { $controls.Add('LOCAL_HOST') }
    if ($ui.ChkSecEvents.IsChecked) { $controls.Add('SECURITY_EVENTS') }
    if ($controls.Count -eq 0) {
        [System.Windows.MessageBox]::Show('Select at least one source.', 'Validation', 'OK', 'Warning') | Out-Null
        return
    }

    $startDate = $ui.DtpPeriodStart.SelectedDate
    $endDate = $ui.DtpPeriodEnd.SelectedDate
    if ($null -eq $startDate -or $null -eq $endDate -or $endDate.Date -lt $startDate.Date) {
        [System.Windows.MessageBox]::Show('Select a valid period start and end date.', 'Validation', 'OK', 'Warning') | Out-Null
        return
    }

    $pStart = [DateTimeOffset]::new($startDate.Year, $startDate.Month, $startDate.Day, 0, 0, 0, [TimeSpan]::Zero)
    $pEnd = [DateTimeOffset]::new($endDate.Year, $endDate.Month, $endDate.Day, 23, 59, 59, [TimeSpan]::Zero)

    $invokeParams = @{
        OutputRoot     = $outRoot
        EngagementRef  = $engRef
        Controls       = [string[]]$controls.ToArray()
        PeriodStartUtc = $pStart
        PeriodEndUtc   = $pEnd
    }

    $domText = $ui.TxtDomainName.Text.Trim()
    if (-not [string]::IsNullOrWhiteSpace($domText)) { $invokeParams['DomainName'] = $domText }
    if ($ui.ChkAdAccess.IsChecked -and $ui.ChkExactLastLogon.IsChecked) { $invokeParams['ExactLastLogon'] = $true }

    $extraText = $ui.TxtExtraGroups.Text.Trim()
    if (-not [string]::IsNullOrWhiteSpace($extraText)) {
        $extraGroups = @($extraText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($extraGroups.Count -gt 0) { $invokeParams['AdditionalPrivilegedGroups'] = $extraGroups }
    }

    Start-BackgroundScript -JobKind 'COLLECT' -ScriptPath $collectScript -Parameters $invokeParams -StatusMessage 'Running collection...'
})

$ui.BtnCopyManifestHash.Add_Click({
    if ($ui.TxtLastManifestSha.Text) {
        [System.Windows.Clipboard]::SetText($ui.TxtLastManifestSha.Text)
        $ui.TxtStatus.Text = 'Copied manifest SHA-256.'
    }
})

$ui.BtnCopySumsHash.Add_Click({
    if ($ui.TxtLastSumsSha.Text) {
        [System.Windows.Clipboard]::SetText($ui.TxtLastSumsSha.Text)
        $ui.TxtStatus.Text = 'Copied SHA256SUMS hash.'
    }
})

$ui.BtnCopyChainHead.Add_Click({
    if ($ui.TxtLastChainHead.Text) {
        [System.Windows.Clipboard]::SetText($ui.TxtLastChainHead.Text)
        $ui.TxtStatus.Text = 'Copied chain head hash.'
    }
})

$ui.BtnOpenBundleDir.Add_Click({
    $dir = $ui.TxtLastBundlePath.Text
    if ($dir -and (Test-Path -LiteralPath $dir -PathType Container)) {
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$dir`""
    }
})

$ui.BtnReviewCollected.Add_Click({
    $ui.MainTabs.SelectedIndex = 1
    Invoke-ExceptionsReview
})

$ui.BtnRunExceptions.Add_Click({ Invoke-ExceptionsReview })

$ui.BtnRemoveFinding.Add_Click({
    $selected = $ui.GridExceptions.SelectedItem
    if ($null -ne $selected) {
        [void]$script:ExceptionRows.Remove($selected)
        $count = $script:ExceptionRows.Count
        $ui.TxtExceptionCount.Text = if ($count -eq 1) { '1 finding' } else { "$count findings" }
        $ui.TxtStatus.Text = 'Removed selected finding.'
    }
})

function Test-PathInsideBundle {
    param([string]$TargetPath, [string]$BundleDir)
    if ([string]::IsNullOrWhiteSpace($TargetPath) -or [string]::IsNullOrWhiteSpace($BundleDir)) { return $false }
    $fullTarget = [System.IO.Path]::GetFullPath($TargetPath)
    $fullBundle = [System.IO.Path]::GetFullPath($BundleDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    return $fullTarget.StartsWith($fullBundle, [System.StringComparison]::OrdinalIgnoreCase)
}

$ui.BtnSaveFindings.Add_Click({
    [void]$ui.GridExceptions.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Cell, $true)
    [void]$ui.GridExceptions.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Row, $true)

    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'
    $dlg.FileName = 'review-findings.csv'
    if (Test-Path -LiteralPath $ui.TxtOutputRoot.Text -PathType Container) { $dlg.InitialDirectory = $ui.TxtOutputRoot.Text }
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            if (Test-PathInsideBundle -TargetPath $dlg.FileName -BundleDir $ui.TxtReviewBundlePath.Text.Trim()) {
                [System.Windows.MessageBox]::Show('Save findings outside the evidence bundle folder so bundle verification stays intact.', 'Attest', 'OK', 'Warning') | Out-Null
                return
            }
            $cols = @('Severity', 'Source', 'Rule', 'Subject', 'Detail', 'Status', 'Owner', 'Notes')
            $saved = Export-DeterministicCsv -LiteralPath $dlg.FileName -Columns $cols -Rows @($script:ExceptionRows) -Overwrite
            $ui.TxtStatus.Text = "Saved $($saved.RowCount) finding(s) to $($dlg.FileName)."
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.BtnLoadFindings.Add_Click({
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv|All Files (*.*)|*.*'
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $imported = @(Import-Csv -LiteralPath $dlg.FileName)
            $script:ExceptionRows.Clear()
            foreach ($row in $imported) {
                $script:ExceptionRows.Add([PSCustomObject]@{
                    Severity = if ($row.PSObject.Properties['Severity']) { [string]$row.Severity } else { '' }
                    Source   = if ($row.PSObject.Properties['Source']) { [string]$row.Source } else { '' }
                    Rule     = if ($row.PSObject.Properties['Rule']) { [string]$row.Rule } else { '' }
                    Subject  = if ($row.PSObject.Properties['Subject']) { [string]$row.Subject } else { '' }
                    Detail   = if ($row.PSObject.Properties['Detail']) { [string]$row.Detail } else { '' }
                    Status   = if ($row.PSObject.Properties['Status'] -and -not [string]::IsNullOrWhiteSpace([string]$row.Status)) { [string]$row.Status } else { 'Open' }
                    Owner    = if ($row.PSObject.Properties['Owner']) { [string]$row.Owner } else { '' }
                    Notes    = if ($row.PSObject.Properties['Notes']) { [string]$row.Notes } else { '' }
                })
            }
            $count = $script:ExceptionRows.Count
            $ui.TxtExceptionCount.Text = if ($count -eq 1) { '1 finding' } else { "$count findings" }
            $ui.TxtStatus.Text = "Loaded $count finding(s) from $($dlg.FileName)."
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.BtnExportUar.Add_Click({
    $bPath = $ui.TxtReviewBundlePath.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($bPath) -or -not (Test-Path -LiteralPath $bPath -PathType Container)) {
        [System.Windows.MessageBox]::Show('Select a valid bundle folder first.', 'Attest', 'OK', 'Warning') | Out-Null
        return
    }

    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'
    $dlg.FileName = 'access-review.csv'
    if (Test-Path -LiteralPath $ui.TxtOutputRoot.Text -PathType Container) { $dlg.InitialDirectory = $ui.TxtOutputRoot.Text }
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            if (Test-PathInsideBundle -TargetPath $dlg.FileName -BundleDir $bPath) {
                [System.Windows.MessageBox]::Show('Save the access list outside the evidence bundle folder so bundle verification stays intact.', 'Attest', 'OK', 'Warning') | Out-Null
                return
            }
            $exported = Export-UserAccessReview -BundlePath $bPath -OutputCsvPath $dlg.FileName
            $ui.TxtStatus.Text = "Exported $($exported.RowCount) privileged accounts to $($dlg.FileName)."
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.BtnBrowseTermCsv.Add_Click({
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv|All Files (*.*)|*.*'
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $ui.TxtTermCsvPath.Text = $dlg.FileName
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.BtnRunTermCheck.Add_Click({
    $bPath = $ui.TxtReviewBundlePath.Text.Trim()
    $termPath = $ui.TxtTermCsvPath.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($bPath) -or -not (Test-Path -LiteralPath $bPath -PathType Container)) {
        [System.Windows.MessageBox]::Show('Select a valid bundle folder first.', 'Attest', 'OK', 'Warning') | Out-Null
        return
    }
    if ([string]::IsNullOrWhiteSpace($termPath) -or -not (Test-Path -LiteralPath $termPath -PathType Leaf)) {
        [System.Windows.MessageBox]::Show('Select a termination list CSV file.', 'Attest', 'OK', 'Warning') | Out-Null
        return
    }

    $termRows = @(Test-TerminatedUsers -BundlePath $bPath -TerminationCsvPath $termPath)
    $ui.GridTermResults.ItemsSource = $termRows
    $matchedCount = @($termRows | Where-Object { $_.MatchSource -ne 'None' }).Count
    $unmatchedCount = $termRows.Count - $matchedCount
    $ui.TxtStatus.Text = "Checked termination list: $matchedCount matched, $unmatchedCount unmatched."
})

$ui.BtnRunVerify.Add_Click({
    $bPath = $ui.TxtVerifyBundlePath.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($bPath) -or -not (Test-Path -LiteralPath $bPath -PathType Container)) {
        [System.Windows.MessageBox]::Show('Select a valid bundle folder.', 'Validation', 'OK', 'Warning') | Out-Null
        return
    }

    $vParams = @{ BundlePath = $bPath }

    $expSha = $ui.TxtExpectedManifestSha.Text.Trim()
    if (-not [string]::IsNullOrWhiteSpace($expSha)) {
        if ($expSha -notmatch '^[0-9a-fA-F]{64}$') {
            [System.Windows.MessageBox]::Show('Expected manifest SHA-256 must be 64 hex characters.', 'Validation', 'OK', 'Warning') | Out-Null
            return
        }
        $vParams['ExpectedManifestSha256'] = $expSha
    }

    $repPath = $ui.TxtVerifyReportPath.Text.Trim()
    if (-not [string]::IsNullOrWhiteSpace($repPath)) { $vParams['ReportPath'] = $repPath }

    Start-BackgroundScript -JobKind 'VERIFY' -ScriptPath $verifyScript -Parameters $vParams -StatusMessage 'Verifying bundle...'
})

$ui.BtnAddVerifyNote.Add_Click({
    $autoPath = $ui.TxtVerifyBundlePath.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($autoPath)) {
        $autoPath = $ui.TxtLastBundlePath.Text.Trim()
    }
    $script:VerifyFindingRows.Add([PSCustomObject]@{
        Category = 'REVIEW_NOTE'
        Path     = $autoPath
        Notes    = ''
    })
    $ui.TxtStatus.Text = 'Added editable note row.'
})

$ui.BtnRemoveVerifyNote.Add_Click({
    $selected = $ui.GridVerifyFindings.SelectedItem
    if ($null -ne $selected) {
        [void]$script:VerifyFindingRows.Remove($selected)
        $ui.TxtStatus.Text = 'Removed selected finding row.'
    }
})

$ui.BtnSaveVerifyFindings.Add_Click({
    [void]$ui.GridVerifyFindings.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Cell, $true)
    [void]$ui.GridVerifyFindings.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Row, $true)

    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'
    $dlg.FileName = 'verification-findings.csv'
    if (Test-Path -LiteralPath $ui.TxtOutputRoot.Text -PathType Container) { $dlg.InitialDirectory = $ui.TxtOutputRoot.Text }
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            if (Test-PathInsideBundle -TargetPath $dlg.FileName -BundleDir $ui.TxtVerifyBundlePath.Text.Trim()) {
                [System.Windows.MessageBox]::Show('Save verification notes outside the evidence bundle folder so bundle verification stays intact.', 'Attest', 'OK', 'Warning') | Out-Null
                return
            }
            $saved = Export-DeterministicCsv -LiteralPath $dlg.FileName -Columns @('Category', 'Path', 'Notes') -Rows @($script:VerifyFindingRows) -Overwrite
            $ui.TxtStatus.Text = "Saved $($saved.RowCount) verification finding(s) to $($dlg.FileName)."
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.BtnLoadTrailFromVerify.Add_Click({
    $bPath = $ui.TxtVerifyBundlePath.Text.Trim()
    if (-not [string]::IsNullOrWhiteSpace($bPath)) {
        $trailFile = Join-Path -Path $bPath -ChildPath 'audit-trail.jsonl'
        Load-AuditTrailFile -FilePath $trailFile
        $ui.MainTabs.SelectedIndex = 3
    }
})

$ui.BtnBrowseTrail.Add_Click({
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Filter = 'Audit Log (*.jsonl)|*.jsonl|All Files (*.*)|*.*'
    try {
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            Load-AuditTrailFile -FilePath $dlg.FileName
        }
    }
    finally {
        $dlg.Dispose()
    }
})

$ui.TxtTrailFilter.Add_TextChanged({
    $needle = $ui.TxtTrailFilter.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($needle)) {
        $ui.GridAuditTrail.ItemsSource = $script:TrailEntries
        return
    }

    $filtered = @($script:TrailEntries | Where-Object {
        ([string]$_.event -like "*$needle*") -or
        ([string]$_.source_label -like "*$needle*") -or
        ([string]$_.status -like "*$needle*") -or
        ([string]$_.detail -like "*$needle*")
    })
    $ui.GridAuditTrail.ItemsSource = $filtered
})

$window.Add_Closed({
    $script:PollTimer.Stop()
    if ($null -ne $script:ActiveJob) {
        $script:ActiveJob.PowerShell.Stop()
        $script:ActiveJob.PowerShell.Dispose()
        $script:ActiveJob = $null
    }
})

if (-not [string]::IsNullOrWhiteSpace($InitialBundlePath) -and (Test-Path -LiteralPath $InitialBundlePath -PathType Container)) {
    $ui.TxtVerifyBundlePath.Text = $InitialBundlePath
    $ui.TxtReviewBundlePath.Text = $InitialBundlePath
    $initTrail = Join-Path -Path $InitialBundlePath -ChildPath 'audit-trail.jsonl'
    if (Test-Path -LiteralPath $initTrail -PathType Leaf) { Load-AuditTrailFile -FilePath $initTrail }
    $ui.MainTabs.SelectedIndex = 2
}
elseif (Test-Path -LiteralPath $defaultOutputDir -PathType Container) {
    $latestTrail = Get-ChildItem -LiteralPath $defaultOutputDir -Directory -ErrorAction SilentlyContinue |
        Sort-Object -Property LastWriteTimeUtc -Descending |
        ForEach-Object { Join-Path -Path $_.FullName -ChildPath 'audit-trail.jsonl' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if ($latestTrail) {
        $latestBundle = Split-Path -Path $latestTrail -Parent
        $ui.TxtVerifyBundlePath.Text = $latestBundle
        $ui.TxtReviewBundlePath.Text = $latestBundle
        Load-AuditTrailFile -FilePath $latestTrail
    }
}

[void]$window.ShowDialog()
