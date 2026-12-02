def has_burst(ip_times, limit, window):
  for i in range(len(ip_times) - limit + 1):
      first = ip_times[i]
      last = ip_times[i + limit - 1]
      if (last - first).total_seconds() <= window:
        return True
      else:
        return False
      
