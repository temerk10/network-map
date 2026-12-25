using Microsoft.UI.Xaml;

namespace NetworkMap;

public partial class App : Application
{
    MainWindow? window;

    public App() => InitializeComponent();

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // NetworkMap.exe [CAPTURE_FILE] [--sample] [--no-lookup]
        window = new MainWindow([.. Environment.GetCommandLineArgs().Skip(1)]);
        window.Activate();
    }
}
