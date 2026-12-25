using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Navigation;
using System.Windows.Shapes;

namespace Project_127_Launcher
{
	/// <summary>
	/// Interaction logic for MainWindow.xaml
	/// </summary>
	public partial class MainWindow : Window
	{
		private static readonly Guid WinTrustGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

		[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
		private struct WinTrustFileInfo
		{
			public uint cbStruct;
			public IntPtr pcwszFilePath;
			public IntPtr hFile;
			public IntPtr pgKnownSubject;
		}

		[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
		private struct WinTrustData
		{
			public uint cbStruct;
			public IntPtr pPolicyCallbackData;
			public IntPtr pSIPClientData;
			public uint dwUIChoice;
			public uint fdwRevocationChecks;
			public uint dwUnionChoice;
			public IntPtr pFile;
			public uint dwStateAction;
			public IntPtr hWVTStateData;
			public IntPtr pwszURLReference;
			public uint dwProvFlags;
			public uint dwUIContext;
			public IntPtr pSignatureSettings;
		}

		[DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
		private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

		private static bool VerifyAuthenticodeSignature(string filePath)
		{
			if (String.IsNullOrEmpty(filePath) || !File.Exists(filePath))
			{
				return false;
			}

			IntPtr filePathPtr = IntPtr.Zero;
			IntPtr fileInfoPtr = IntPtr.Zero;
			IntPtr trustDataPtr = IntPtr.Zero;
			try
			{
				filePathPtr = Marshal.StringToHGlobalUni(filePath);

				var fileInfo = new WinTrustFileInfo();
				fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo));
				fileInfo.pcwszFilePath = filePathPtr;
				fileInfoPtr = Marshal.AllocHGlobal((int)fileInfo.cbStruct);
				Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

				var trustData = new WinTrustData();
				trustData.cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustData));
				trustData.dwUIChoice = 2;
				trustData.dwUnionChoice = 1;
				trustData.pFile = fileInfoPtr;
				trustData.dwStateAction = 1;
				trustData.dwProvFlags = 0x1000;
				trustDataPtr = Marshal.AllocHGlobal((int)trustData.cbStruct);
				Marshal.StructureToPtr(trustData, trustDataPtr, false);

				Guid action = WinTrustGenericVerifyV2;
				int result = WinVerifyTrust(IntPtr.Zero, ref action, trustDataPtr);

				trustData = (WinTrustData)Marshal.PtrToStructure(trustDataPtr, typeof(WinTrustData));
				trustData.dwStateAction = 2;
				Marshal.StructureToPtr(trustData, trustDataPtr, false);
				WinVerifyTrust(IntPtr.Zero, ref action, trustDataPtr);

				return result == 0;
			}
			catch
			{
				return false;
			}
			finally
			{
				if (trustDataPtr != IntPtr.Zero) Marshal.FreeHGlobal(trustDataPtr);
				if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
				if (filePathPtr != IntPtr.Zero) Marshal.FreeHGlobal(filePathPtr);
			}
		}

		public MainWindow()
		{
			InitializeComponent();

			string ProjectInstallationPath = Process.GetCurrentProcess().MainModule.FileName.Substring(0, Process.GetCurrentProcess().MainModule.FileName.LastIndexOf('\\'));

			string filePath = ProjectInstallationPath.TrimEnd('\\') + @"\UglyFiles\Project 1.27.exe";

			string[] args = Environment.GetCommandLineArgs();

			for (int i = 0; i <= args.Length - 1; i++)
			{
				if (args[i].ToLower() == "-ImportBuild".ToLower())
				{
					Task.Delay(1000).GetAwaiter().GetResult();

					// i+1 exists
					if (i < args.Length - 1)
					{
						string ImportPath = args[i + 1].TrimStart('"').TrimEnd('"');

						if (File.Exists(ImportPath))
						{
							if (!VerifyAuthenticodeSignature(ImportPath))
							{
								MessageBox.Show("Refusing to import an executable without a valid Authenticode signature.", "Project 127 Launcher", MessageBoxButton.OK, MessageBoxImage.Error);
								return;
							}

							foreach (Process myP in Process.GetProcessesByName("Project 1.27"))
							{
								myP.Kill();
							}

							if (File.Exists(filePath + ".BACKUP"))
							{
								File.Delete(filePath + ".BACKUP");
							}
							File.Move(filePath, filePath + ".BACKUP");

							if (File.Exists(filePath))
							{
								File.Delete(filePath);
							}
							File.Move(ImportPath, filePath);


							Process pp = new Process();
							pp.StartInfo.FileName = filePath;
							pp.StartInfo.UseShellExecute = true;
							pp.StartInfo.Verb = "runas";
							pp.Start();

							this.Close();
							Environment.Exit(0);
						}
					}
				}
			}



			string arg = string.Join(" ", args.Skip(1).ToArray());

			Process p = new Process();
			p.StartInfo.FileName = filePath;
			p.StartInfo.Arguments = arg;
			p.StartInfo.UseShellExecute = true;
			p.StartInfo.Verb = "runas";
			p.Start();

			this.Close();
		}
	}
}
