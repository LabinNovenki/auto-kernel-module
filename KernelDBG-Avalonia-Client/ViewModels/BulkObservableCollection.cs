using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace KernelDBG.Avalonia.Client.ViewModels;

/// <summary>
/// Applies large snapshots with one Reset notification instead of one UI update per row.
/// All callers must use this collection from the UI thread.
/// </summary>
public sealed class BulkObservableCollection<T> : ObservableCollection<T>
{
    public void ReplaceAll(IEnumerable<T> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        CheckReentrancy();
        Items.Clear();
        foreach (var value in values) Items.Add(value);
        RaiseReset();
    }

    public void PrependRange(IEnumerable<T> values, int maximumCount)
    {
        ArgumentNullException.ThrowIfNull(values);
        if (maximumCount < 0) throw new ArgumentOutOfRangeException(nameof(maximumCount));

        CheckReentrancy();
        var index = 0;
        foreach (var value in values)
        {
            Items.Insert(index, value);
            index++;
        }
        while (Items.Count > maximumCount) Items.RemoveAt(Items.Count - 1);
        RaiseReset();
    }

    private void RaiseReset()
    {
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
